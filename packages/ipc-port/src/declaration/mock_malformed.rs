//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) and persisted minimal regression fixtures for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, IpcPresenceReceiptProduct,
    IpcPrincipalAuthMechanism, SingleUsePresenceNonce,
};
use super::mock_principal_and_frame::{
    IpcControlPrincipalConstructorParamsOverrides, IpcFrameEnvelopeConstructorParamsOverrides,
    build_ipc_control_principal_product, build_ipc_frame_envelope_product,
};
use super::mock_products::{
    IpcPresenceReceiptConstructorParamsOverrides, SingleUsePresenceNonceConstructorParamsOverrides,
    build_control_auth_token_for_form, build_ipc_presence_receipt_product,
    build_single_use_presence_nonce,
};

/// Persisted minimal regression fixtures replayed ahead of seeded generation against [`SingleUsePresenceNonce::decode_raw_bytes`].
pub const PRESENCE_NONCE_REGRESSION_FIXTURES: &[&[u8]] = &[
    &[],
    &[0_u8],
    &[2_u8, 1_u8, 15_u8],
    &[1_u8, 0_u8, 15_u8],
    &[1_u8, 1_u8, 1_u8],
];

/// Persisted minimal regression fixtures replayed ahead of seeded generation against [`IpcPresenceReceiptProduct::decode_raw_bytes`].
pub const PRESENCE_RECEIPT_REGRESSION_FIXTURES: &[&[u8]] = &[
    &[],
    &[0_u8],
    &[9_u8, 1_u8, 15_u8],
    &[1_u8, 1_u8, 1_u8],
    &[1_u8, 99_u8, 15_u8],
];

/// Persisted minimal regression fixtures replayed ahead of seeded generation against [`IpcControlPrincipalProduct::decode_metadata_bytes`].
pub const CONTROL_PRINCIPAL_REGRESSION_FIXTURES: &[&[u8]] = &[
    &[],
    &[0_u8],
    &[1_u8, 1_u8],
    &[1_u8, 0_u8, 1_u8, 1_u8, 0_u8, 0_u8],
    &[1_u8, 1_u8, 1_u8, 1_u8, 2_u8, 0_u8],
    &[1_u8, 1_u8, 1_u8, 1_u8, 0_u8, 1_u8],
];

/// Persisted minimal regression fixtures replayed ahead of seeded generation against [`IpcFrameEnvelopeProduct::decode_raw_bytes`].
pub const FRAME_ENVELOPE_REGRESSION_FIXTURES: &[&[u8]] = &[
    &[],
    &[0_u8],
    &[2_u8; 41],
    &[1_u8; 40],
    &[1_u8, 0_u8, 1_u8, 1_u8],
];

fn mutate_byte(base: &[u8], index: usize, value: u8) -> Vec<u8> {
    let mut out = base.to_vec();
    if let Some(slot) = out.get_mut(index) {
        *slot = value;
    }
    out
}

fn zero_range(base: &[u8], start: usize, end: usize) -> Vec<u8> {
    let mut out = base.to_vec();
    if let Some(slice) = out.get_mut(start..end) {
        slice.fill(0_u8);
    }
    out
}

/// Shrinking malformed-encoding `proptest` generator emitting corrupt raw bytes under `form_descriptor` for [`SingleUsePresenceNonce::decode_raw_bytes`].
pub fn arb_malformed_presence_nonce_bytes(
    form_descriptor: IpcPresenceNonceFormDescriptor,
) -> BoxedStrategy<Vec<u8>> {
    let seed = build_single_use_presence_nonce(SingleUsePresenceNonceConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid = seed.wrapper.expose_secret_bytes().to_vec();
    let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length,
        principal_form,
        allowed_surface,
        ..
    } = form_descriptor;
    let principal_bytes_len = match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => 20_usize,
        PrincipalIdFormDescriptor::ProtocolBytes64 => 64_usize,
    };
    let other_surface = match allowed_surface {
        IpcPresenceConfirmationSurface::DaemonDesktopDialog => {
            IpcPresenceConfirmationSurface::PlatformNativePrompt.wire_code()
        }
        IpcPresenceConfirmationSurface::PlatformNativePrompt => {
            IpcPresenceConfirmationSurface::DaemonDesktopDialog.wire_code()
        }
    };
    let issued_offset = 36 + principal_bytes_len;
    let nonce_len_offset = issued_offset + 16;
    let nonce_start = nonce_len_offset + 1;

    let truncated = valid[..valid.len() - 1].to_vec();
    let mut trailing = valid.clone();
    trailing.push(0xFF_u8);
    let bad_version = mutate_byte(&valid, 0, 0_u8);
    let bad_surface_code = mutate_byte(&valid, 1, 99_u8);
    let mismatched_surface = mutate_byte(&valid, 1, other_surface);
    let non_presence_op = mutate_byte(
        &valid,
        2,
        IpcOperationIdentifier::PackageResolve.wire_code(),
    );
    let zero_corr = zero_range(&valid, 3, 35);
    let bad_pf_code = mutate_byte(&valid, 35, 0_u8);
    let zero_principal = zero_range(&valid, 36, 36 + principal_bytes_len);
    let zero_issued = zero_range(&valid, issued_offset, issued_offset + 8);
    let zero_expires = zero_range(&valid, issued_offset + 8, issued_offset + 16);
    let wrong_nonce_len = mutate_byte(
        &valid,
        nonce_len_offset,
        u8::try_from(nonce_byte_length)
            .expect("valid nonce length fits u8")
            .saturating_sub(1),
    );
    let zero_nonce = zero_range(&valid, nonce_start, nonce_start + nonce_byte_length);

    prop_oneof![
        Just(Vec::new()),
        Just(truncated),
        Just(trailing),
        Just(bad_version),
        Just(bad_surface_code),
        Just(mismatched_surface),
        Just(non_presence_op),
        Just(zero_corr),
        Just(bad_pf_code),
        Just(zero_principal),
        Just(zero_issued),
        Just(zero_expires),
        Just(wrong_nonce_len),
        Just(zero_nonce),
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator wrapping corrupt encodings inside [`SingleUsePresenceNonce`] under `form_descriptor`.
pub fn arb_malformed_single_use_presence_nonce(
    form_descriptor: IpcPresenceNonceFormDescriptor,
) -> BoxedStrategy<SingleUsePresenceNonce> {
    arb_malformed_presence_nonce_bytes(form_descriptor)
        .prop_filter("non-empty for SingleUseWrapper", |bytes| !bytes.is_empty())
        .prop_map(move |corrupt_bytes| {
            let declared_byte_length = corrupt_bytes.len();
            let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length,
                }),
                material: Some(SingleUseMaterial::Public(corrupt_bytes)),
            });
            SingleUsePresenceNonce {
                form_descriptor,
                wrapper,
            }
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator emitting corrupt raw bytes under `form_descriptor` for [`IpcPresenceReceiptProduct::decode_raw_bytes`].
pub fn arb_malformed_presence_receipt_bytes(
    form_descriptor: IpcPresenceReceiptFormDescriptor,
) -> BoxedStrategy<Vec<u8>> {
    let seed = build_ipc_presence_receipt_product(IpcPresenceReceiptConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid = seed.encoding;
    let IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form,
        confirmation_surface,
    } = form_descriptor;
    let principal_bytes_len = match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => 20_usize,
        PrincipalIdFormDescriptor::ProtocolBytes64 => 64_usize,
    };
    let other_surface = match confirmation_surface {
        IpcPresenceConfirmationSurface::DaemonDesktopDialog => {
            IpcPresenceConfirmationSurface::PlatformNativePrompt.wire_code()
        }
        IpcPresenceConfirmationSurface::PlatformNativePrompt => {
            IpcPresenceConfirmationSurface::DaemonDesktopDialog.wire_code()
        }
    };
    let digest_offset = 36 + principal_bytes_len;
    let ts_offset = digest_offset + 64;
    let consent_offset = ts_offset + 8;

    let truncated = valid[..valid.len() - 1].to_vec();
    let mut trailing = valid.clone();
    trailing.push(0x01_u8);
    let bad_version = mutate_byte(&valid, 0, 2_u8);
    let bad_surface = mutate_byte(&valid, 1, 0_u8);
    let mismatched_surface = mutate_byte(&valid, 1, other_surface);
    let non_presence_op = mutate_byte(&valid, 2, IpcOperationIdentifier::StatusHealth.wire_code());
    let zero_corr = zero_range(&valid, 3, 35);
    let bad_pf = mutate_byte(&valid, 35, 99_u8);
    let zero_principal = zero_range(&valid, 36, 36 + principal_bytes_len);
    let zero_digest = zero_range(&valid, digest_offset, digest_offset + 64);
    let zero_ts = zero_range(&valid, ts_offset, ts_offset + 8);
    let bad_bool = mutate_byte(&valid, consent_offset, 2_u8);
    let consent_false = mutate_byte(&valid, consent_offset, 0_u8);

    prop_oneof![
        Just(Vec::new()),
        Just(truncated),
        Just(trailing),
        Just(bad_version),
        Just(bad_surface),
        Just(mismatched_surface),
        Just(non_presence_op),
        Just(zero_corr),
        Just(bad_pf),
        Just(zero_principal),
        Just(zero_digest),
        Just(zero_ts),
        Just(bad_bool),
        Just(consent_false),
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator wrapping corrupt bytes in [`IpcPresenceReceiptProduct`].
pub fn arb_malformed_ipc_presence_receipt_product(
    form_descriptor: IpcPresenceReceiptFormDescriptor,
) -> BoxedStrategy<IpcPresenceReceiptProduct> {
    arb_malformed_presence_receipt_bytes(form_descriptor)
        .prop_map(move |encoding| IpcPresenceReceiptProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator emitting corrupt metadata bytes for [`IpcControlPrincipalProduct::decode_metadata_bytes`].
pub fn arb_malformed_control_principal_metadata_bytes(
    form_descriptor: IpcControlPrincipalFormDescriptor,
) -> BoxedStrategy<Vec<u8>> {
    let seed = build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid = seed.encoding;
    let truncated = valid[..valid.len() - 1].to_vec();
    let mut trailing = valid.clone();
    trailing.push(0xEE_u8);
    let bad_version = mutate_byte(&valid, 0, 7_u8);
    let bad_form_code = mutate_byte(&valid, 1, 0_u8);
    let other_form_code = match form_descriptor {
        IpcControlPrincipalFormDescriptor::PackageCallerOnly => 2_u8,
        IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds { .. } => 3_u8,
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile { .. } => 1_u8,
    };
    let mismatched_form_code = mutate_byte(&valid, 1, other_form_code);
    let bad_mech = mutate_byte(&valid, 2, 0_u8);
    let other_mech = match form_descriptor.auth_mechanism() {
        IpcPrincipalAuthMechanism::UnauthenticatedLocal => {
            IpcPrincipalAuthMechanism::OsPeerCredentials.wire_code()
        }
        IpcPrincipalAuthMechanism::OsPeerCredentials => {
            IpcPrincipalAuthMechanism::UserOnlyTokenFile.wire_code()
        }
        IpcPrincipalAuthMechanism::UserOnlyTokenFile => {
            IpcPrincipalAuthMechanism::UnauthenticatedLocal.wire_code()
        }
    };
    let mismatched_mech = mutate_byte(&valid, 2, other_mech);
    let bad_tier = mutate_byte(&valid, 3, 99_u8);
    let bad_has_principal = mutate_byte(&valid, 4, 2_u8);
    let flipped_has_token = mutate_byte(
        &valid,
        valid.len() - 1,
        if form_descriptor.auth_mechanism().requires_secret_token() {
            0_u8
        } else {
            1_u8
        },
    );
    let bad_has_token = mutate_byte(&valid, valid.len() - 1, 5_u8);

    prop_oneof![
        Just(Vec::new()),
        Just(truncated),
        Just(trailing),
        Just(bad_version),
        Just(bad_form_code),
        Just(mismatched_form_code),
        Just(bad_mech),
        Just(mismatched_mech),
        Just(bad_tier),
        Just(bad_has_principal),
        Just(flipped_has_token),
        Just(bad_has_token),
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator wrapping corrupt metadata or mismatched auth tokens inside [`IpcControlPrincipalProduct`].
pub fn arb_malformed_ipc_control_principal_product(
    form_descriptor: IpcControlPrincipalFormDescriptor,
) -> BoxedStrategy<IpcControlPrincipalProduct> {
    let wrong_token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 48,
    };
    let valid_seed =
        build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let valid_encoding = valid_seed.encoding;
    let corrupt_metadata = arb_malformed_control_principal_metadata_bytes(form_descriptor)
        .prop_map(move |encoding| {
            let auth_token = form_descriptor
                .token_secret_form()
                .map(build_control_auth_token_for_form);
            IpcControlPrincipalProduct {
                form_descriptor,
                encoding,
                auth_token,
            }
        });
    let wrong_token_state = Just(valid_encoding).prop_map(move |encoding| {
        let auth_token = match form_descriptor {
            IpcControlPrincipalFormDescriptor::PackageCallerOnly
            | IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds { .. } => {
                Some(build_control_auth_token_for_form(wrong_token_form))
            }
            IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile { .. } => None,
        };
        IpcControlPrincipalProduct {
            form_descriptor,
            encoding,
            auth_token,
        }
    });
    prop_oneof![corrupt_metadata, wrong_token_state].boxed()
}

/// Shrinking malformed-encoding `proptest` generator emitting corrupt raw bytes under `form_descriptor` for [`IpcFrameEnvelopeProduct::decode_raw_bytes`].
pub fn arb_malformed_frame_envelope_bytes(
    form_descriptor: IpcFrameEnvelopeFormDescriptor,
) -> BoxedStrategy<Vec<u8>> {
    let seed = build_ipc_frame_envelope_product(IpcFrameEnvelopeConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid = seed.encoding;
    let IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction,
        frame_bound,
        authority_tier,
        requires_idempotency_key,
    } = form_descriptor;
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes,
        max_outbound_frame_bytes,
        ..
    } = frame_bound;
    let dir_max = match direction {
        IpcFrameDirection::Inbound => max_inbound_frame_bytes,
        IpcFrameDirection::Outbound => max_outbound_frame_bytes,
    };
    let other_direction = match direction {
        IpcFrameDirection::Inbound => IpcFrameDirection::Outbound.wire_code(),
        IpcFrameDirection::Outbound => IpcFrameDirection::Inbound.wire_code(),
    };
    let other_tier = match authority_tier {
        IpcCallerAuthorityTier::AnyLocalCaller => {
            IpcCallerAuthorityTier::ControlPrincipal.wire_code()
        }
        IpcCallerAuthorityTier::ControlPrincipal => {
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence.wire_code()
        }
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
            IpcCallerAuthorityTier::AnyLocalCaller.wire_code()
        }
    };
    let truncated = valid[..valid.len() - 1].to_vec();
    let mut trailing = valid.clone();
    trailing.push(0x99_u8);
    let bad_version = mutate_byte(&valid, 0, 9_u8);
    let bad_dir_code = mutate_byte(&valid, 1, 0_u8);
    let mismatched_dir = mutate_byte(&valid, 1, other_direction);
    let bad_tier_code = mutate_byte(&valid, 2, 0_u8);
    let mismatched_tier = mutate_byte(&valid, 2, other_tier);
    let bad_op_code = mutate_byte(&valid, 3, 250_u8);
    let zero_corr = zero_range(&valid, 4, 36);
    let bad_has_key = mutate_byte(&valid, 36, 2_u8);
    let flipped_has_key = mutate_byte(
        &valid,
        36,
        if requires_idempotency_key { 0_u8 } else { 1_u8 },
    );
    let oversized_len = usize::try_from(dir_max)
        .unwrap_or(256)
        .saturating_add(1)
        .min(1_048_577);
    let oversized = if oversized_len <= 4_096 {
        vec![0xFF_u8; oversized_len]
    } else {
        bad_version.clone()
    };

    prop_oneof![
        Just(Vec::new()),
        Just(truncated),
        Just(trailing),
        Just(bad_version),
        Just(bad_dir_code),
        Just(mismatched_dir),
        Just(bad_tier_code),
        Just(mismatched_tier),
        Just(bad_op_code),
        Just(zero_corr),
        Just(bad_has_key),
        Just(flipped_has_key),
        Just(oversized),
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator wrapping corrupt wire bytes inside [`IpcFrameEnvelopeProduct`].
pub fn arb_malformed_ipc_frame_envelope_product(
    form_descriptor: IpcFrameEnvelopeFormDescriptor,
) -> BoxedStrategy<IpcFrameEnvelopeProduct> {
    arb_malformed_frame_envelope_bytes(form_descriptor)
        .prop_map(move |encoding| IpcFrameEnvelopeProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}
