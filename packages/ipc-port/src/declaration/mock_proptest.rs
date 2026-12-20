//! Multi-sample deterministic seeded `proptest` form builders (`arb_*`) covering every closed form-descriptor variant, bound extreme, and seeded interior range for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, MIN_ISSUED_AT_UNIX_MILLIS,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};

use super::interface::{
    IpcCallerAuthorityTier, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
    IpcFrameBoundFormDescriptor, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptConstructorParams,
    IpcPresenceReceiptFormDescriptor, IpcPresenceReceiptProduct, IpcPresenceReceiptView,
    MAX_INBOUND_QUEUE_DEPTH, MAX_IPC_ENDPOINT_LABEL_BYTES, MAX_PRE_PARSE_FRAME_BYTES,
    MAX_PRESENCE_CONFIRMATION_TTL_MILLIS, MAX_PRESENCE_NONCE_BYTES, MIN_INBOUND_QUEUE_DEPTH,
    MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS, MIN_PRESENCE_NONCE_BYTES,
    PresenceNonceView, SingleUsePresenceNonce, SingleUsePresenceNonceConstructorParams,
};

const ENDPOINT_LABEL_ALNUM_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
pub(super) const MAX_PROPTEST_PAYLOAD_BODY_BYTES: usize = 512;

pub(super) fn arb_non_zero_fixed_bytes<const N: usize>() -> BoxedStrategy<[u8; N]> {
    let mut low = [0_u8; N];
    if let Some(last) = low.last_mut() {
        *last = 1_u8;
    }
    let mut high = [0_u8; N];
    if let Some(first) = high.first_mut() {
        *first = 0x80_u8;
    }
    let all_ff = [u8::MAX; N];
    let interior = (0_usize..N, 1_u8..=u8::MAX, collection::vec(any::<u8>(), N)).prop_map(
        move |(idx, nz, raw)| {
            let mut out = [0_u8; N];
            out.copy_from_slice(&raw);
            out[idx] = nz;
            out
        },
    );
    prop_oneof![Just(low), Just(high), Just(all_ff), interior].boxed()
}

fn arb_non_zero_vec(len: usize) -> BoxedStrategy<Vec<u8>> {
    let mut low = vec![0_u8; len];
    if let Some(last) = low.last_mut() {
        *last = 1_u8;
    }
    let all_ff = vec![u8::MAX; len];
    let interior = (
        0_usize..len,
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), len),
    )
        .prop_map(move |(idx, nz, mut raw)| {
            raw[idx] = nz;
            raw
        });
    prop_oneof![Just(low), Just(all_ff), interior].boxed()
}

pub(super) fn arb_principal_for_form(
    form: PrincipalIdFormDescriptor,
) -> BoxedStrategy<PrincipalId> {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            arb_non_zero_fixed_bytes::<EVM_PRINCIPAL_ID_BYTES>()
                .prop_map(|bytes| {
                    build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                        view: Some(PrincipalIdView::EvmBytes20(
                            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                                bytes: Some(bytes),
                            }),
                        )),
                    })
                })
                .boxed()
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()
                .prop_map(|bytes| {
                    build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        view: Some(PrincipalIdView::ProtocolBytes64(
                            build_protocol_bytes64_principal_view(
                                ProtocolBytes64PrincipalViewOverrides { bytes: Some(bytes) },
                            ),
                        )),
                    })
                })
                .boxed()
        }
    }
}

fn arb_presence_required_operation() -> BoxedStrategy<IpcOperationIdentifier> {
    let ops: Vec<BoxedStrategy<IpcOperationIdentifier>> = IpcOperationIdentifier::ALL
        .into_iter()
        .filter(|op| op.requires_local_presence())
        .map(|op| Just(op).boxed())
        .collect();
    Union::new(ops).boxed()
}

pub(super) fn arb_operation_for_envelope_form(
    authority_tier: IpcCallerAuthorityTier,
    requires_idempotency_key: bool,
) -> BoxedStrategy<IpcOperationIdentifier> {
    let ops: Vec<BoxedStrategy<IpcOperationIdentifier>> = IpcOperationIdentifier::ALL
        .into_iter()
        .filter(|op| {
            authority_tier.satisfies_required_tier(op.required_authority_tier())
                && op.is_mutating() == requires_idempotency_key
        })
        .map(|op| Just(op).boxed())
        .collect();
    Union::new(ops).boxed()
}

pub(super) fn arb_valid_timestamp() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_ISSUED_AT_UNIX_MILLIS),
        Just(1_700_000_000_000_u64),
        MIN_ISSUED_AT_UNIX_MILLIS..=(u64::MAX - MAX_PRESENCE_CONFIRMATION_TTL_MILLIS),
    ]
    .boxed()
}

/// Multi-sample `proptest` strategy for valid [`IpcEndpointLabel`] covering length extremes and interior ASCII characters.
pub fn arb_ipc_endpoint_label() -> BoxedStrategy<IpcEndpointLabel> {
    let min_label = "a".to_owned();
    let max_label = "z".repeat(MAX_IPC_ENDPOINT_LABEL_BYTES);
    let dotted = "chaintorrent.daemon-1_node.v1".to_owned();
    let interior = collection::vec(
        0_usize..ENDPOINT_LABEL_ALNUM_ALPHABET.len(),
        1..=MAX_IPC_ENDPOINT_LABEL_BYTES,
    )
    .prop_map(|indices| {
        let bytes: Vec<u8> = indices
            .into_iter()
            .map(|idx| ENDPOINT_LABEL_ALNUM_ALPHABET[idx])
            .collect();
        String::from_utf8(bytes).expect("ASCII alphabet always yields valid UTF-8")
    });
    prop_oneof![Just(min_label), Just(max_label), Just(dotted), interior]
        .prop_map(|label| {
            IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams { label })
                .expect("generated label satisfies IpcEndpointLabel invariants")
        })
        .boxed()
}

/// Multi-sample `proptest` strategy covering valid [`IpcFrameBoundFormDescriptor`] extremes and interior ranges.
pub fn arb_frame_bound_form_descriptor() -> BoxedStrategy<IpcFrameBoundFormDescriptor> {
    let bound_val = prop_oneof![
        Just(MIN_PRE_PARSE_FRAME_BYTES),
        Just(MAX_PRE_PARSE_FRAME_BYTES),
        MIN_PRE_PARSE_FRAME_BYTES..=MAX_PRE_PARSE_FRAME_BYTES,
    ];
    let queue_val = prop_oneof![
        Just(MIN_INBOUND_QUEUE_DEPTH),
        Just(MAX_INBOUND_QUEUE_DEPTH),
        MIN_INBOUND_QUEUE_DEPTH..=MAX_INBOUND_QUEUE_DEPTH,
    ];
    (bound_val.clone(), bound_val, queue_val)
        .prop_map(
            |(max_inbound_frame_bytes, max_outbound_frame_bytes, max_inbound_queue_depth)| {
                IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                    max_inbound_frame_bytes,
                    max_outbound_frame_bytes,
                    max_inbound_queue_depth,
                }
            },
        )
        .boxed()
}

/// Multi-sample `proptest` strategy covering every valid [`IpcPresenceNonceFormDescriptor`] bound extreme and variant.
pub fn arb_presence_nonce_form_descriptor() -> BoxedStrategy<IpcPresenceNonceFormDescriptor> {
    let nonce_len = prop_oneof![
        Just(MIN_PRESENCE_NONCE_BYTES),
        Just(MAX_PRESENCE_NONCE_BYTES),
        MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES,
    ];
    let ttl = prop_oneof![
        Just(MIN_PRESENCE_CONFIRMATION_TTL_MILLIS),
        Just(MAX_PRESENCE_CONFIRMATION_TTL_MILLIS),
        MIN_PRESENCE_CONFIRMATION_TTL_MILLIS..=MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
    ];
    let principal_form = prop_oneof![
        Just(PrincipalIdFormDescriptor::EvmBytes20),
        Just(PrincipalIdFormDescriptor::ProtocolBytes64),
    ];
    let surface = prop_oneof![
        Just(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
        Just(IpcPresenceConfirmationSurface::PlatformNativePrompt),
    ];
    (nonce_len, ttl, principal_form, surface)
        .prop_map(
            |(nonce_byte_length, max_ttl_millis, principal_form, allowed_surface)| {
                IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                    nonce_byte_length,
                    max_ttl_millis,
                    principal_form,
                    allowed_surface,
                }
            },
        )
        .boxed()
}

/// Multi-sample `proptest` form builder producing valid [`SingleUsePresenceNonce`] instances under `form_descriptor`.
pub fn arb_single_use_presence_nonce_for_form(
    form_descriptor: IpcPresenceNonceFormDescriptor,
) -> BoxedStrategy<SingleUsePresenceNonce> {
    let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length,
        max_ttl_millis,
        principal_form,
        allowed_surface,
    } = form_descriptor;
    let lifetime = prop_oneof![Just(1_u64), Just(max_ttl_millis), 1_u64..=max_ttl_millis];
    (
        arb_presence_required_operation(),
        arb_non_zero_fixed_bytes::<CORRELATION_ID_BYTE_LENGTH>(),
        arb_principal_for_form(principal_form),
        arb_valid_timestamp(),
        lifetime,
        arb_non_zero_vec(nonce_byte_length),
    )
        .prop_map(
            move |(operation, correlation_id, principal, issued_at, ttl, nonce_bytes)| {
                let expires_at_unix_millis = issued_at.saturating_add(ttl);
                SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
                    form_descriptor,
                    view: PresenceNonceView {
                        operation,
                        correlation_id,
                        principal,
                        allowed_surface,
                        issued_at_unix_millis: issued_at,
                        expires_at_unix_millis,
                        nonce_bytes,
                    },
                })
                .expect("generated presence nonce view satisfies form invariants")
            },
        )
        .boxed()
}

/// Multi-sample `proptest` form builder producing valid [`SingleUsePresenceNonce`] instances across all form extremes.
pub fn arb_single_use_presence_nonce() -> BoxedStrategy<SingleUsePresenceNonce> {
    arb_presence_nonce_form_descriptor()
        .prop_flat_map(arb_single_use_presence_nonce_for_form)
        .boxed()
}

/// Multi-sample `proptest` strategy covering all valid [`IpcPresenceReceiptFormDescriptor`] combinations.
pub fn arb_presence_receipt_form_descriptor() -> BoxedStrategy<IpcPresenceReceiptFormDescriptor> {
    let principal_form = prop_oneof![
        Just(PrincipalIdFormDescriptor::EvmBytes20),
        Just(PrincipalIdFormDescriptor::ProtocolBytes64),
    ];
    let surface = prop_oneof![
        Just(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
        Just(IpcPresenceConfirmationSurface::PlatformNativePrompt),
    ];
    (principal_form, surface)
        .prop_map(|(principal_form, confirmation_surface)| {
            IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
                principal_form,
                confirmation_surface,
            }
        })
        .boxed()
}

/// Multi-sample `proptest` form builder producing valid [`IpcPresenceReceiptProduct`] instances under `form_descriptor`.
pub fn arb_ipc_presence_receipt_product_for_form(
    form_descriptor: IpcPresenceReceiptFormDescriptor,
) -> BoxedStrategy<IpcPresenceReceiptProduct> {
    let IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form,
        confirmation_surface,
    } = form_descriptor;
    (
        arb_presence_required_operation(),
        arb_non_zero_fixed_bytes::<CORRELATION_ID_BYTE_LENGTH>(),
        arb_principal_for_form(principal_form),
        arb_non_zero_fixed_bytes::<KEYED_DIGEST_BYTE_LENGTH>(),
        arb_valid_timestamp(),
    )
        .prop_map(
            move |(operation, correlation_id, principal, digest_bytes, confirmed_at)| {
                IpcPresenceReceiptProduct::try_new(IpcPresenceReceiptConstructorParams {
                    form_descriptor,
                    view: IpcPresenceReceiptView {
                        operation,
                        correlation_id,
                        principal,
                        confirmation_surface,
                        nonce_digest: KeyedDigest {
                            bytes: digest_bytes,
                        },
                        confirmed_at_unix_millis: confirmed_at,
                        consent_trace_recorded: true,
                    },
                })
                .expect("generated presence receipt view satisfies form invariants")
            },
        )
        .boxed()
}

/// Multi-sample `proptest` form builder producing valid [`IpcPresenceReceiptProduct`] instances across all forms.
pub fn arb_ipc_presence_receipt_product() -> BoxedStrategy<IpcPresenceReceiptProduct> {
    arb_presence_receipt_form_descriptor()
        .prop_flat_map(arb_ipc_presence_receipt_product_for_form)
        .boxed()
}
