//! Shrinking malformed-encoding and mismatched-relation `proptest` generators wrapped under valid form descriptors.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};

use super::interface::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationKind, LifecycleOperationKind,
    LifecycleServiceRegistrationState, MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
    MAX_LIFECYCLE_DEADLINE_MILLIS, MAX_LIFECYCLE_LEASE_TTL_MILLIS,
    MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES, MAX_LIFECYCLE_UNIT_NAME_BYTES,
    MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleCommandFormDescriptor,
    LifecycleOutcomeFormDescriptor, LifecycleUnitName, LifecycleUnitNameConstructorParams,
};
use super::interface_products::{
    LifecycleAuthorizationView, LifecycleCommandProduct, LifecycleCommandProductReceiptParams,
    LifecycleOutcomeProduct, SingleUseLifecycleAuthorizationConstructorParams,
    SingleUseLifecycleAuthorizationProduct,
};
use super::mock_outcomes::RelatedLifecycleInputPair;
use super::mock_products::{
    wrap_untrusted_lifecycle_command_bytes, wrap_untrusted_lifecycle_outcome_bytes,
    wrap_untrusted_single_use_lifecycle_authorization_bytes,
};
use super::mock_proptest::{
    arb_confirmation_nonce, arb_lifecycle_command_product, arb_lifecycle_command_product_for_form,
    arb_single_use_lifecycle_authorization_for_form, arb_timestamp_millis,
};
use super::mock_proptest_outcomes::arb_lifecycle_outcome_product_for_form;

pub(super) struct CommandFrameOffsets {
    pub(super) is_service: bool,
    pub(super) principal_len: usize,
    pub(super) unit_len_offset: usize,
    pub(super) unit_slot_offset: usize,
    pub(super) principal_offset: usize,
    pub(super) token_offset: usize,
    pub(super) duration_offset: usize,
}

pub(super) fn command_frame_offsets(form: LifecycleCommandFormDescriptor) -> CommandFrameOffsets {
    let is_service = matches!(form, LifecycleCommandFormDescriptor::DaemonService { .. });
    let principal_len = match form.principal_id_form() {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    };
    let unit_len_offset = if is_service { 10 } else { 6 };
    let unit_slot_offset = unit_len_offset + 1;
    let principal_offset = unit_slot_offset + MAX_LIFECYCLE_UNIT_NAME_BYTES;
    let total_len = form.encoded_byte_length();
    CommandFrameOffsets {
        is_service,
        principal_len,
        unit_len_offset,
        unit_slot_offset,
        principal_offset,
        token_offset: total_len - 16,
        duration_offset: total_len - 8,
    }
}

pub(super) struct AuthorizationFrameOffsets {
    pub(super) principal_len: usize,
    pub(super) unit_len_offset: usize,
    pub(super) unit_slot_offset: usize,
    pub(super) principal_offset: usize,
    pub(super) nonce_offset: usize,
    pub(super) token_offset: usize,
    pub(super) ts_offset: usize,
}

pub(super) fn authorization_frame_offsets(
    form: LifecycleAuthorizationFormDescriptor,
) -> AuthorizationFrameOffsets {
    let principal_len = match form.principal_id_form {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    };
    let unit_len_offset = 5;
    let unit_slot_offset = 6;
    let principal_offset = unit_slot_offset + MAX_LIFECYCLE_UNIT_NAME_BYTES;
    let nonce_offset = principal_offset + principal_len;
    let token_offset = nonce_offset + LIFECYCLE_CONFIRMATION_NONCE_BYTES;
    let ts_offset = token_offset + 8;
    AuthorizationFrameOffsets {
        principal_len,
        unit_len_offset,
        unit_slot_offset,
        principal_offset,
        nonce_offset,
        token_offset,
        ts_offset,
    }
}

/// Corrupts a valid encoded `LifecycleCommandProduct` frame deterministically according to `kind`.
fn corrupt_command_frame(
    form: LifecycleCommandFormDescriptor,
    mut bytes: Vec<u8>,
    kind: u8,
) -> Vec<u8> {
    let offsets = command_frame_offsets(form);
    match kind {
        0 => Vec::new(),
        1 => vec![0x01_u8; MAX_LIFECYCLE_COMMAND_ENCODED_BYTES + 1],
        2 => {
            bytes[0] = 0_u8;
            bytes
        }
        3 => {
            bytes[0] = 2_u8;
            bytes
        }
        4 => {
            bytes.pop();
            bytes
        }
        5 => {
            // Non-canonical zero-right-padding in 64-byte unit name slot.
            bytes[offsets.unit_len_offset] = 1_u8;
            bytes[offsets.unit_slot_offset] = b'a';
            bytes[offsets.unit_slot_offset + 1] = b'x';
            bytes
        }
        6 => {
            // Invalid unit name containing "..".
            bytes[offsets.unit_len_offset] = 4_u8;
            bytes[offsets.unit_slot_offset
                ..offsets.unit_slot_offset + MAX_LIFECYCLE_UNIT_NAME_BYTES]
                .fill(0_u8);
            bytes[offsets.unit_slot_offset..offsets.unit_slot_offset + 4].copy_from_slice(b"a..b");
            bytes
        }
        7 => {
            // All-zero principal bytes.
            bytes[offsets.principal_offset..offsets.principal_offset + offsets.principal_len]
                .fill(0_u8);
            bytes
        }
        8 => {
            // Zero fencing token (8 bytes before last 8-byte duration/deadline).
            bytes[offsets.token_offset..offsets.token_offset + 8].fill(0_u8);
            bytes
        }
        9 => {
            // Out-of-bounds lease TTL or operation deadline (below floor).
            let low = if offsets.is_service {
                MIN_LIFECYCLE_DEADLINE_MILLIS - 1
            } else {
                MIN_LIFECYCLE_LEASE_TTL_MILLIS - 1
            };
            bytes[offsets.duration_offset..offsets.duration_offset + 8]
                .copy_from_slice(&low.to_be_bytes());
            bytes
        }
        10 => {
            // Out-of-bounds lease TTL or operation deadline (above ceiling).
            let high = if offsets.is_service {
                MAX_LIFECYCLE_DEADLINE_MILLIS + 1
            } else {
                MAX_LIFECYCLE_LEASE_TTL_MILLIS + 1
            };
            bytes[offsets.duration_offset..offsets.duration_offset + 8]
                .copy_from_slice(&high.to_be_bytes());
            bytes
        }
        11 => {
            // Non-canonical boolean byte on DaemonService, or wrong target-kind operation on Lock.
            if offsets.is_service {
                bytes[9] = 2_u8;
            } else {
                bytes[1] = LifecycleOperationKind::InstallService.wire_code();
            }
            bytes
        }
        _ => {
            // Invalid operation wire code 0.
            bytes[1] = 0_u8;
            bytes
        }
    }
}

/// Shrinking malformed-encoding `proptest` generator wrapped under a valid `form` for [`LifecycleCommandProduct`].
pub fn arb_malformed_lifecycle_command_product(
    form: LifecycleCommandFormDescriptor,
) -> BoxedStrategy<LifecycleCommandProduct> {
    (arb_lifecycle_command_product_for_form(form), 0_u8..=12_u8)
        .prop_map(move |(valid, kind)| {
            let corrupted = corrupt_command_frame(form, valid.encoding, kind);
            wrap_untrusted_lifecycle_command_bytes(form, corrupted)
        })
        .boxed()
}

/// Corrupts a valid encoded `SingleUseLifecycleAuthorizationProduct` frame deterministically according to `kind`.
fn corrupt_authorization_frame(
    form: LifecycleAuthorizationFormDescriptor,
    mut bytes: Vec<u8>,
    kind: u8,
) -> Vec<u8> {
    let offsets = authorization_frame_offsets(form);
    match kind {
        0 => Vec::new(),
        1 => {
            bytes[0] = 0_u8;
            bytes
        }
        2 => {
            bytes[0] = 2_u8;
            bytes
        }
        3 => {
            bytes.pop();
            bytes
        }
        4 => {
            bytes[1] = 99_u8;
            bytes
        }
        5 => {
            bytes[offsets.unit_len_offset] = 1_u8;
            bytes[offsets.unit_slot_offset] = b'a';
            bytes[offsets.unit_slot_offset + 1] = b'z';
            bytes
        }
        6 => {
            bytes[offsets.unit_len_offset] = 3_u8;
            bytes[offsets.unit_slot_offset
                ..offsets.unit_slot_offset + MAX_LIFECYCLE_UNIT_NAME_BYTES]
                .fill(0_u8);
            bytes[offsets.unit_slot_offset..offsets.unit_slot_offset + 3].copy_from_slice(b"BAD");
            bytes
        }
        7 => {
            bytes[offsets.principal_offset..offsets.principal_offset + offsets.principal_len]
                .fill(0_u8);
            bytes
        }
        8 => {
            bytes[offsets.nonce_offset..offsets.nonce_offset + LIFECYCLE_CONFIRMATION_NONCE_BYTES]
                .fill(0_u8);
            bytes
        }
        9 => {
            bytes[offsets.token_offset..offsets.token_offset + 8].fill(0_u8);
            bytes
        }
        _ => {
            bytes[offsets.ts_offset..offsets.ts_offset + 8].fill(0_u8);
            bytes
        }
    }
}

/// Shrinking malformed-encoding `proptest` generator wrapped under a valid `form` for [`SingleUseLifecycleAuthorizationProduct`].
pub fn arb_malformed_single_use_lifecycle_authorization(
    form: LifecycleAuthorizationFormDescriptor,
) -> BoxedStrategy<SingleUseLifecycleAuthorizationProduct> {
    (
        arb_single_use_lifecycle_authorization_for_form(form),
        0_u8..=10_u8,
    )
        .prop_map(move |(valid, kind)| {
            let raw = valid.wrapper.expose_secret_bytes().to_vec();
            let corrupted = corrupt_authorization_frame(form, raw, kind);
            wrap_untrusted_single_use_lifecycle_authorization_bytes(form, corrupted)
        })
        .boxed()
}

/// Flips one byte of a validated [`PrincipalId`] to produce a distinct valid principal of identical form.
fn distinct_principal(principal: &PrincipalId) -> PrincipalId {
    match principal.form_descriptor() {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let decoded = principal
                .decode_receipt(
                    protocol_products::deployment_identity::PrincipalIdReceiptParams {
                        accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
                    },
                )
                .expect("valid EvmBytes20 principal must decode");
            let mut bytes = match decoded {
                PrincipalIdView::EvmBytes20(view) => view.bytes,
                PrincipalIdView::ProtocolBytes64(_) => [0x01_u8; EVM_PRINCIPAL_ID_BYTES],
            };
            bytes[0] = bytes[0].wrapping_add(1);
            if bytes == [0_u8; EVM_PRINCIPAL_ID_BYTES] {
                bytes[0] = 2_u8;
            }
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
            })
            .expect("distinct EvmBytes20 principal must be valid")
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let decoded = principal
                .decode_receipt(
                    protocol_products::deployment_identity::PrincipalIdReceiptParams {
                        accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    },
                )
                .expect("valid ProtocolBytes64 principal must decode");
            let mut bytes = match decoded {
                PrincipalIdView::ProtocolBytes64(view) => view.bytes,
                PrincipalIdView::EvmBytes20(_) => [0x01_u8; BYTES64_IDENTIFIER_BYTES],
            };
            bytes[0] = bytes[0].wrapping_add(1);
            if bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                bytes[0] = 2_u8;
            }
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
            })
            .expect("distinct ProtocolBytes64 principal must be valid")
        }
    }
}

/// Shrinking `proptest` generator emitting mismatched [`RelatedLifecycleInputPair`] values refused by relational `decode_receipt`.
pub fn arb_mismatched_lifecycle_input_pair() -> BoxedStrategy<RelatedLifecycleInputPair> {
    (
        arb_lifecycle_command_product(),
        proptest::sample::select(LifecycleAuthorizationKind::ALL.to_vec()),
        arb_confirmation_nonce(),
        arb_timestamp_millis(),
        0_u8..=2_u8,
    )
        .prop_map(
            |(
                command,
                authorization_kind,
                confirmation_nonce,
                issued_at_unix_millis,
                mismatch_kind,
            )| {
                let cmd_form = command.form_descriptor();
                let cmd_view = command
                    .decode_receipt(LifecycleCommandProductReceiptParams {
                        accepted_form: cmd_form,
                    })
                    .expect("generated command must decode");
                let mut owner_principal = cmd_view.owner_principal().clone();
                let mut service_unit_id = cmd_view.service_unit_id().clone();
                let mut minimum_fencing_token = cmd_view.fencing_token();
                match mismatch_kind {
                    0 => {
                        owner_principal = distinct_principal(&owner_principal);
                    }
                    1 => {
                        let replacement = if service_unit_id.as_str() == "mismatch-unit-a" {
                            "mismatch-unit-b"
                        } else {
                            "mismatch-unit-a"
                        };
                        service_unit_id =
                            LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
                                name: replacement.to_owned(),
                            })
                            .expect("replacement unit name must be valid");
                    }
                    _ => {
                        if let Ok(higher) = minimum_fencing_token.advance() {
                            minimum_fencing_token = higher;
                        } else {
                            owner_principal = distinct_principal(&owner_principal);
                        }
                    }
                }
                let auth_form = LifecycleAuthorizationFormDescriptor {
                    authorization_kind,
                    privilege_scope: cmd_form.privilege_scope(),
                    lock_scope: cmd_form.lock_scope(),
                    principal_id_form: cmd_form.principal_id_form(),
                };
                let authorization = SingleUseLifecycleAuthorizationProduct::try_new(
                    SingleUseLifecycleAuthorizationConstructorParams {
                        form_descriptor: auth_form,
                        view: LifecycleAuthorizationView {
                            authorization_kind,
                            privilege_scope: cmd_form.privilege_scope(),
                            lock_scope: cmd_form.lock_scope(),
                            owner_principal,
                            service_unit_id,
                            confirmation_nonce,
                            minimum_fencing_token,
                            issued_at_unix_millis,
                        },
                    },
                )
                .expect("mismatched authorization must still be standalone-valid");
                RelatedLifecycleInputPair {
                    command,
                    authorization,
                }
            },
        )
        .boxed()
}

/// Corrupts a valid encoded `LifecycleOutcomeProduct` frame deterministically according to `kind`.
fn corrupt_outcome_frame(
    form: LifecycleOutcomeFormDescriptor,
    mut bytes: Vec<u8>,
    kind: u8,
) -> Vec<u8> {
    let is_service = matches!(form, LifecycleOutcomeFormDescriptor::ServiceOutcome { .. });
    let principal_len = match form.principal_id_form() {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    };
    let unit_len_offset = if is_service { 12 } else { 8 };
    let unit_slot_offset = unit_len_offset + 1;
    let principal_offset = unit_slot_offset + 64;
    let token_offset = bytes.len() - 16;
    let ts_offset = bytes.len() - 8;
    match kind {
        0 => Vec::new(),
        1 => vec![0x01_u8; MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES + 1],
        2 => {
            bytes[0] = 0_u8;
            bytes
        }
        3 => {
            bytes[0] = 2_u8;
            bytes
        }
        4 => {
            bytes.pop();
            bytes
        }
        5 => {
            // Non-canonical provisional boolean byte.
            let prov_offset = if is_service { 8 } else { 6 };
            bytes[prov_offset] = 2_u8;
            bytes
        }
        6 => {
            // Non-canonical unit-name zero padding.
            bytes[unit_len_offset] = 1_u8;
            bytes[unit_slot_offset] = b'a';
            bytes[unit_slot_offset + 1] = b'z';
            bytes
        }
        7 => {
            // All-zero principal bytes.
            bytes[principal_offset..principal_offset + principal_len].fill(0_u8);
            bytes
        }
        8 => {
            // Zero fencing token.
            bytes[token_offset..token_offset + 8].fill(0_u8);
            bytes
        }
        9 => {
            // Zero observation timestamp.
            bytes[ts_offset..ts_offset + 8].fill(0_u8);
            bytes
        }
        10 => {
            // On ServiceOutcome: Installed/NotInstalled binary-commitment contradiction.
            if is_service {
                let binary_offset = principal_offset + principal_len + BYTES64_IDENTIFIER_BYTES;
                bytes[9] = LifecycleServiceRegistrationState::NotInstalled.wire_code();
                bytes[binary_offset..binary_offset + 64].fill(0xAA_u8);
            } else {
                bytes[7] = 99_u8;
            }
            bytes
        }
        11 => {
            if is_service {
                let binary_offset = principal_offset + principal_len + BYTES64_IDENTIFIER_BYTES;
                bytes[9] = LifecycleServiceRegistrationState::InstalledEnabled.wire_code();
                bytes[binary_offset..binary_offset + 64].fill(0_u8);
            } else {
                bytes[1] = 99_u8;
            }
            bytes
        }
        _ => {
            // Unknown host platform wire code.
            bytes[2] = 0_u8;
            bytes
        }
    }
}

/// Shrinking malformed-encoding `proptest` generator wrapped under a valid `form` for [`LifecycleOutcomeProduct`].
pub fn arb_malformed_lifecycle_outcome_product(
    form: LifecycleOutcomeFormDescriptor,
) -> BoxedStrategy<LifecycleOutcomeProduct> {
    let kinds = prop_oneof![
        1 => Just(0_u8),
        1 => Just(1_u8),
        10 => 2_u8..=12_u8,
    ];
    (arb_lifecycle_outcome_product_for_form(form), kinds)
        .prop_map(move |(valid, kind)| {
            let corrupted = corrupt_outcome_frame(form, valid.encoding, kind);
            wrap_untrusted_lifecycle_outcome_bytes(form, corrupted)
        })
        .boxed()
}
