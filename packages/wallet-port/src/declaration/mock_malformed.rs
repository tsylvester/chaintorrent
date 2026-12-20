//! Malformed-wrapper builders and shrinking malformed-encoding `proptest` generators for `CAIP-10` account strings, `WalletSessionBinding`, and `WalletSigningRequest`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    MAX_WALLET_SESSION_BINDING_ENCODED_BYTES, WalletIdentifier, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequestFormDescriptor,
};
use super::interface_error::{
    MalformedCaip10TextStrategy, MalformedWalletSessionBindingParams,
    MalformedWalletSigningRequestParams, RawWalletProductBytesStrategy,
    WalletSessionBindingStrategy, WalletSigningRequestStrategy,
};
use super::interface_products::{WalletSessionBinding, WalletSigningRequest};
use super::mock_products::{
    WalletSessionBindingConstructorParamsOverrides, WalletSigningRequestConstructorParamsOverrides,
    build_wallet_session_binding, build_wallet_signing_request,
};

/// Optional field overrides for [`build_malformed_wallet_session_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MalformedWalletSessionBindingParamsOverrides {
    /// Optional replacement valid session form descriptor wrapping corrupt bytes.
    pub form_descriptor: Option<WalletSessionFormDescriptor>,
    /// Optional replacement corrupt raw byte vector.
    pub raw_bytes: Option<Vec<u8>>,
}

/// Builds a [`WalletSessionBinding`] carrying corrupt bytes under a valid [`WalletSessionFormDescriptor`] for receipt-decoder refusal tests.
pub fn build_malformed_wallet_session_binding(
    overrides: MalformedWalletSessionBindingParamsOverrides,
) -> WalletSessionBinding {
    let params = MalformedWalletSessionBindingParams {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(WalletSessionFormDescriptor::Eip1193BaseEip712),
        raw_bytes: overrides.raw_bytes.unwrap_or_else(|| vec![0_u8; 4]),
    };
    WalletSessionBinding::from_raw_for_test(params.form_descriptor, params.raw_bytes)
}

/// Optional field overrides for [`build_malformed_wallet_signing_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MalformedWalletSigningRequestParamsOverrides {
    /// Optional replacement valid signing-request form descriptor wrapping corrupt bytes.
    pub form_descriptor: Option<WalletSigningRequestFormDescriptor>,
    /// Optional replacement corrupt raw byte vector.
    pub raw_bytes: Option<Vec<u8>>,
}

/// Builds a [`WalletSigningRequest`] carrying corrupt bytes under a valid [`WalletSigningRequestFormDescriptor`] for receipt-decoder refusal tests.
pub fn build_malformed_wallet_signing_request(
    overrides: MalformedWalletSigningRequestParamsOverrides,
) -> WalletSigningRequest {
    let params = MalformedWalletSigningRequestParams {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(WalletSigningRequestFormDescriptor::BaseEip712),
        raw_bytes: overrides.raw_bytes.unwrap_or_else(|| vec![0_u8; 4]),
    };
    WalletSigningRequest::from_raw_for_test(params.form_descriptor, params.raw_bytes)
}

/// Shrinking malformed-encoding generator emitting invalid `CAIP-10` account strings (`BS32`).
pub fn arb_malformed_caip10_account_text() -> MalformedCaip10TextStrategy {
    prop_oneof![
        Just(String::new()),
        Just("eip155:1:0x1234".to_owned()),
        Just(format!("chainpq:1:0x{}", "a".repeat(148))),
        Just(format!("eip155:0:0x{}", "11".repeat(20))),
        Just(format!("eip155:01:0x{}", "11".repeat(20))),
        Just(format!("unknown:1:0x{}", "11".repeat(20))),
        Just(format!("eip155:8453:{}", "11".repeat(20))),
        Just(format!("eip155:8453:0x{}", "AA".repeat(20))),
        Just(format!("eip155:8453:0x{}", "zz".repeat(20))),
        Just(format!("eip155:8453:0x{}", "00".repeat(20))),
        Just(format!("eip155:8453:0x{}", "11".repeat(64))),
        Just(format!("chainpq:512001:0x{}", "11".repeat(20))),
        Just(format!("chainpq:512001:0x{}", "00".repeat(64))),
        Just(format!("chainpq:512001:0x{}", "AB".repeat(64))),
        Just(format!("eip155:8453:0x{}:extra", "11".repeat(20))),
    ]
    .boxed()
}

/// Shrinking malformed-encoding generator emitting corrupt raw byte frames for `WalletSessionBinding`.
pub fn arb_malformed_wallet_session_binding_bytes(
    form_descriptor: WalletSessionFormDescriptor,
) -> RawWalletProductBytesStrategy {
    let valid_bytes =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        })
        .raw_encoding_for_test()
        .to_vec();
    let principal_len = match form_descriptor.caip2_namespace() {
        Caip2ChainNamespace::Eip155 => 20_usize,
        Caip2ChainNamespace::ChainPq => 64_usize,
    };
    let protocol_offset = 11 + principal_len;
    let scheme_offset = protocol_offset + 1;
    let commitment_offset = scheme_offset + 2;
    let posture_offset = commitment_offset + 64;

    let bad_version = {
        let base = valid_bytes.clone();
        prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |bad_ver| {
            let mut b = base.clone();
            b[0] = bad_ver;
            b
        })
    };
    let bad_member = {
        let base = valid_bytes.clone();
        Just(base).prop_map(move |mut b| {
            b[1] = match form_descriptor.wallet_identifier() {
                WalletIdentifier::Eip1193 => WalletIdentifier::WalletConnect.wire_code(),
                WalletIdentifier::WalletConnect => WalletIdentifier::Eip1193.wire_code(),
            };
            b
        })
    };
    let bad_namespace = {
        let base = valid_bytes.clone();
        prop_oneof![Just(0_u8), Just(99_u8)].prop_map(move |bad_ns| {
            let mut b = base.clone();
            b[2] = bad_ns;
            b
        })
    };
    let zero_chain_id = {
        let mut b = valid_bytes.clone();
        b[3..11].fill(0);
        Just(b)
    };
    let zero_principal = {
        let mut b = valid_bytes.clone();
        b[11..(11 + principal_len)].fill(0);
        Just(b)
    };
    let bad_protocol = {
        let mut b = valid_bytes.clone();
        b[protocol_offset] = match form_descriptor.signing_protocol() {
            WalletSigningProtocol::Eip712TypedDataV4 => {
                WalletSigningProtocol::ChainPqCtSignIntent.wire_code()
            }
            WalletSigningProtocol::ChainPqCtSignIntent => {
                WalletSigningProtocol::Eip712TypedDataV4.wire_code()
            }
        };
        Just(b)
    };
    let bad_scheme = {
        let mut b = valid_bytes.clone();
        let bad_code =
            if form_descriptor == WalletSessionFormDescriptor::WalletConnectChainPqSignIntent {
                SignatureSchemeId::Secp256k1.wire_code().to_be_bytes()
            } else {
                0xFFFF_u16.to_be_bytes()
            };
        b[scheme_offset..(scheme_offset + 2)].copy_from_slice(&bad_code);
        Just(b)
    };
    let zero_commitment = {
        let mut b = valid_bytes.clone();
        b[commitment_offset..(commitment_offset + 64)].fill(0);
        Just(b)
    };
    let bad_posture = {
        let mut b = valid_bytes.clone();
        b[posture_offset] = 0_u8;
        Just(b)
    };
    let truncated = {
        let mut b = valid_bytes.clone();
        b.pop();
        Just(b)
    };
    let trailing = {
        let mut b = valid_bytes;
        b.push(0xAA);
        Just(b)
    };
    let oversized = Just(vec![1_u8; MAX_WALLET_SESSION_BINDING_ENCODED_BYTES + 1]);

    prop_oneof![
        Just(Vec::new()),
        oversized,
        bad_version,
        bad_member,
        bad_namespace,
        zero_chain_id,
        zero_principal,
        bad_protocol,
        bad_scheme,
        zero_commitment,
        bad_posture,
        truncated,
        trailing,
    ]
    .boxed()
}

/// Shrinking malformed-encoding generator wrapping corrupt bytes into [`WalletSessionBinding`] under `form_descriptor`.
pub fn arb_malformed_wallet_session_binding_for_form(
    form_descriptor: WalletSessionFormDescriptor,
) -> WalletSessionBindingStrategy {
    arb_malformed_wallet_session_binding_bytes(form_descriptor)
        .prop_map(move |raw_bytes| {
            build_malformed_wallet_session_binding(MalformedWalletSessionBindingParamsOverrides {
                form_descriptor: Some(form_descriptor),
                raw_bytes: Some(raw_bytes),
            })
        })
        .boxed()
}

/// Shrinking malformed-encoding generator emitting corrupt [`WalletSessionBinding`] wrappers across all session forms.
pub fn arb_malformed_wallet_session_binding() -> WalletSessionBindingStrategy {
    select(WalletSessionFormDescriptor::ALL.to_vec())
        .prop_flat_map(arb_malformed_wallet_session_binding_for_form)
        .boxed()
}

/// Shrinking malformed-encoding generator emitting corrupt raw byte frames for `WalletSigningRequest`.
pub fn arb_malformed_wallet_signing_request_bytes(
    form_descriptor: WalletSigningRequestFormDescriptor,
) -> RawWalletProductBytesStrategy {
    let valid_bytes =
        build_wallet_signing_request(WalletSigningRequestConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        })
        .raw_encoding_for_test()
        .to_vec();
    let header_len = form_descriptor.header_byte_length();
    let (
        contract_offset,
        identity_offset,
        signer_acct_offset,
        principal_len,
        action_offset,
        expiry_offset,
        digest_offset,
        digest_len,
        scheme_offset,
        commitment_offset,
        payload_len_offset,
    ) = match form_descriptor {
        WalletSigningRequestFormDescriptor::BaseEip712 => (
            9_usize, 29_usize, 49_usize, 20_usize, 69_usize, 78_usize, 86_usize, 32_usize,
            150_usize, 152_usize, 216_usize,
        ),
        WalletSigningRequestFormDescriptor::ChainPqSignIntent => (
            9_usize, 73_usize, 137_usize, 64_usize, 201_usize, 210_usize, 218_usize, 64_usize,
            282_usize, 284_usize, 348_usize,
        ),
    };

    let bad_version = {
        let base = valid_bytes.clone();
        prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |bad_ver| {
            let mut b = base.clone();
            b[0] = bad_ver;
            b
        })
    };
    let truncated_header = Just(valid_bytes[..(header_len - 1)].to_vec());
    let zero_chain_id = {
        let mut b = valid_bytes.clone();
        b[1..9].fill(0);
        Just(b)
    };
    let zero_contract = {
        let mut b = valid_bytes.clone();
        b[contract_offset..(contract_offset + principal_len)].fill(0);
        Just(b)
    };
    let zero_identity = {
        let mut b = valid_bytes.clone();
        b[identity_offset..(identity_offset + principal_len)].fill(0);
        Just(b)
    };
    let zero_signer_acct = {
        let mut b = valid_bytes.clone();
        b[signer_acct_offset..(signer_acct_offset + principal_len)].fill(0);
        Just(b)
    };
    let bad_action = {
        let mut b = valid_bytes.clone();
        b[action_offset] = 0_u8;
        Just(b)
    };
    let zero_expiry = {
        let mut b = valid_bytes.clone();
        b[expiry_offset..(expiry_offset + 8)].fill(0);
        Just(b)
    };
    let zero_digest = {
        let mut b = valid_bytes.clone();
        b[digest_offset..(digest_offset + digest_len)].fill(0);
        Just(b)
    };
    let disallowed_scheme = {
        let mut b = valid_bytes.clone();
        b[action_offset] = IntentActionKind::RotatePqKeyCommitment.wire_code();
        b[scheme_offset..(scheme_offset + 2)]
            .copy_from_slice(&SignatureSchemeId::Secp256k1.wire_code().to_be_bytes());
        Just(b)
    };
    let zero_commitment = {
        let mut b = valid_bytes.clone();
        b[commitment_offset..(commitment_offset + 64)].fill(0);
        Just(b)
    };
    let zero_payload_len = {
        let mut b = valid_bytes[..header_len].to_vec();
        b[payload_len_offset..(payload_len_offset + 4)].copy_from_slice(&0_u32.to_be_bytes());
        Just(b)
    };
    let oversized_declared_len = {
        let mut b = valid_bytes.clone();
        let too_large = u32::try_from(MAX_INTENT_CALL_PAYLOAD_BYTES + 1)
            .expect("MAX_INTENT_CALL_PAYLOAD_BYTES + 1 fits in u32");
        b[payload_len_offset..(payload_len_offset + 4)].copy_from_slice(&too_large.to_be_bytes());
        Just(b)
    };
    let trailing_byte = {
        let mut b = valid_bytes.clone();
        b.push(0xFF);
        Just(b)
    };
    let truncated_payload = {
        let mut b = valid_bytes;
        b.pop();
        Just(b)
    };

    prop_oneof![
        Just(Vec::new()),
        bad_version,
        truncated_header,
        zero_chain_id,
        zero_contract,
        zero_identity,
        zero_signer_acct,
        bad_action,
        zero_expiry,
        zero_digest,
        disallowed_scheme,
        zero_commitment,
        zero_payload_len,
        oversized_declared_len,
        trailing_byte,
        truncated_payload,
        proptest::collection::vec(any::<u8>(), 1..=32),
    ]
    .boxed()
}

/// Shrinking malformed-encoding generator wrapping corrupt bytes into [`WalletSigningRequest`] under `form_descriptor`.
pub fn arb_malformed_wallet_signing_request_for_form(
    form_descriptor: WalletSigningRequestFormDescriptor,
) -> WalletSigningRequestStrategy {
    arb_malformed_wallet_signing_request_bytes(form_descriptor)
        .prop_map(move |raw_bytes| {
            build_malformed_wallet_signing_request(MalformedWalletSigningRequestParamsOverrides {
                form_descriptor: Some(form_descriptor),
                raw_bytes: Some(raw_bytes),
            })
        })
        .boxed()
}

/// Shrinking malformed-encoding generator emitting corrupt [`WalletSigningRequest`] wrappers across all signing-request forms.
pub fn arb_malformed_wallet_signing_request() -> WalletSigningRequestStrategy {
    select(WalletSigningRequestFormDescriptor::ALL.to_vec())
        .prop_flat_map(arb_malformed_wallet_signing_request_for_form)
        .boxed()
}
