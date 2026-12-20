//! Shrinking malformed-encoding `proptest` generators and internal raw-frame constructors for [`super`] boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{HostTargetFormDescriptor, PathSyntaxKind, StoreRootFormDescriptor};

use super::interface::{
    HostTargetProduct, MAX_STORE_ROOT_V1_ENCODED_BYTES, PlatformPathsProductEncodingVersion,
    STORE_ROOT_V1_HEADER_BYTES, StoreRootDirectoryProduct,
};

pub(super) struct RawStoreRootFrameParams<'a> {
    pub(super) version_wire: u8,
    pub(super) root_wire: u8,
    pub(super) principal_wire: u8,
    pub(super) syntax_wire: u8,
    pub(super) scope_wire: u8,
    pub(super) max_path_bytes: u16,
    pub(super) declared_path_bytes: u16,
    pub(super) payload: &'a [u8],
}

pub(super) fn raw_host_target_product(
    form_descriptor: HostTargetFormDescriptor,
    encoding: Vec<u8>,
) -> HostTargetProduct {
    HostTargetProduct {
        form_descriptor,
        encoding,
    }
}

pub(super) fn raw_store_root_product(
    form_descriptor: StoreRootFormDescriptor,
    encoding: Vec<u8>,
) -> StoreRootDirectoryProduct {
    StoreRootDirectoryProduct {
        form_descriptor,
        encoding,
    }
}

pub(super) fn encode_raw_store_root_frame(params: RawStoreRootFrameParams<'_>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(STORE_ROOT_V1_HEADER_BYTES + params.payload.len());
    buf.push(params.version_wire);
    buf.push(params.root_wire);
    buf.push(params.principal_wire);
    buf.push(params.syntax_wire);
    buf.push(params.scope_wire);
    buf.extend_from_slice(&params.max_path_bytes.to_be_bytes());
    buf.extend_from_slice(&params.declared_path_bytes.to_be_bytes());
    buf.extend_from_slice(params.payload);
    buf
}

fn flip_path_syntax(syntax: PathSyntaxKind) -> PathSyntaxKind {
    match syntax {
        PathSyntaxKind::PosixAbsolute => PathSyntaxKind::WindowsAbsolute,
        PathSyntaxKind::WindowsAbsolute => PathSyntaxKind::PosixAbsolute,
    }
}

fn flip_principal_form(form: PrincipalIdFormDescriptor) -> PrincipalIdFormDescriptor {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdFormDescriptor::ProtocolBytes64,
        PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdFormDescriptor::EvmBytes20,
    }
}

/// Shrinking malformed-encoding `proptest` generator for [`HostTargetProduct`] wrapped under valid `form_descriptor`.
pub fn arb_malformed_host_target_product(
    form_descriptor: HostTargetFormDescriptor,
) -> BoxedStrategy<HostTargetProduct> {
    let v1 = PlatformPathsProductEncodingVersion::V1.wire_code();
    let syntax = form_descriptor.path_syntax().wire_code();
    let arch = form_descriptor.architecture().wire_code();
    let scope = form_descriptor.permission_scope().wire_code();
    let bad_version =
        prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |ver| vec![ver, syntax, arch, scope]);
    let bad_length = prop_oneof![
        collection::vec(any::<u8>(), 0_usize..3_usize),
        collection::vec(any::<u8>(), 4_usize..=8_usize),
    ]
    .prop_map(move |mut tail| {
        let mut out = Vec::with_capacity(1 + tail.len());
        out.push(v1);
        out.append(&mut tail);
        out
    });
    let bad_wire_code = prop_oneof![
        prop_oneof![Just(0_u8), 3_u8..=u8::MAX].prop_map(move |b| vec![v1, b, arch, scope]),
        prop_oneof![Just(0_u8), 3_u8..=u8::MAX].prop_map(move |b| vec![v1, syntax, b, scope]),
        prop_oneof![Just(0_u8), 3_u8..=u8::MAX].prop_map(move |b| vec![v1, syntax, arch, b]),
    ];
    let mismatched_descriptor = Just(vec![
        v1,
        flip_path_syntax(form_descriptor.path_syntax()).wire_code(),
        arch,
        scope,
    ]);
    prop_oneof![
        Just(Vec::new()),
        bad_version,
        bad_length,
        bad_wire_code,
        mismatched_descriptor,
    ]
    .prop_map(move |encoding| raw_host_target_product(form_descriptor, encoding))
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`StoreRootDirectoryProduct`] wrapped under valid `form_descriptor`.
pub fn arb_malformed_store_root_directory_product(
    form_descriptor: StoreRootFormDescriptor,
    holder_principal_form: PrincipalIdFormDescriptor,
) -> BoxedStrategy<StoreRootDirectoryProduct> {
    let v1 = PlatformPathsProductEncodingVersion::V1.wire_code();
    let root = form_descriptor.store_root_kind().wire_code();
    let principal = holder_principal_form.wire_code();
    let syntax = form_descriptor.path_syntax().wire_code();
    let scope = form_descriptor.permission_scope().wire_code();
    let limit = form_descriptor.max_path_bytes();
    let valid_path = match form_descriptor.path_syntax() {
        PathSyntaxKind::PosixAbsolute => b"/ct/ok".as_slice(),
        PathSyntaxKind::WindowsAbsolute => b"C:\\ct\\ok".as_slice(),
    };
    let valid_len = u16::try_from(valid_path.len()).expect("short path fits u16");

    let empty_buf = Just(Vec::new());
    let oversized_buf = Just(vec![v1; MAX_STORE_ROOT_V1_ENCODED_BYTES + 1]);
    let bad_version = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |bad_ver| {
        encode_raw_store_root_frame(RawStoreRootFrameParams {
            version_wire: bad_ver,
            root_wire: root,
            principal_wire: principal,
            syntax_wire: syntax,
            scope_wire: scope,
            max_path_bytes: limit,
            declared_path_bytes: valid_len,
            payload: valid_path,
        })
    });
    let truncated_header = collection::vec(any::<u8>(), 0_usize..=(STORE_ROOT_V1_HEADER_BYTES - 2))
        .prop_map(move |mut tail| {
            let mut out = Vec::with_capacity(1 + tail.len());
            out.push(v1);
            out.append(&mut tail);
            out
        });
    let bad_header_field = prop_oneof![
        Just(encode_raw_store_root_frame(RawStoreRootFrameParams {
            version_wire: v1,
            root_wire: 0_u8,
            principal_wire: principal,
            syntax_wire: syntax,
            scope_wire: scope,
            max_path_bytes: limit,
            declared_path_bytes: valid_len,
            payload: valid_path,
        })),
        Just(encode_raw_store_root_frame(RawStoreRootFrameParams {
            version_wire: v1,
            root_wire: root,
            principal_wire: 0_u8,
            syntax_wire: syntax,
            scope_wire: scope,
            max_path_bytes: limit,
            declared_path_bytes: valid_len,
            payload: valid_path,
        })),
        Just(encode_raw_store_root_frame(RawStoreRootFrameParams {
            version_wire: v1,
            root_wire: root,
            principal_wire: principal,
            syntax_wire: 0_u8,
            scope_wire: scope,
            max_path_bytes: limit,
            declared_path_bytes: valid_len,
            payload: valid_path,
        })),
        Just(encode_raw_store_root_frame(RawStoreRootFrameParams {
            version_wire: v1,
            root_wire: root,
            principal_wire: principal,
            syntax_wire: syntax,
            scope_wire: 0_u8,
            max_path_bytes: limit,
            declared_path_bytes: valid_len,
            payload: valid_path,
        })),
        Just(encode_raw_store_root_frame(RawStoreRootFrameParams {
            version_wire: v1,
            root_wire: root,
            principal_wire: principal,
            syntax_wire: syntax,
            scope_wire: scope,
            max_path_bytes: 0_u16,
            declared_path_bytes: valid_len,
            payload: valid_path,
        })),
    ];
    let bad_payload_len = Just(encode_raw_store_root_frame(RawStoreRootFrameParams {
        version_wire: v1,
        root_wire: root,
        principal_wire: principal,
        syntax_wire: syntax,
        scope_wire: scope,
        max_path_bytes: limit,
        declared_path_bytes: valid_len + 1,
        payload: valid_path,
    }));
    let invalid_utf8 = Just(encode_raw_store_root_frame(RawStoreRootFrameParams {
        version_wire: v1,
        root_wire: root,
        principal_wire: principal,
        syntax_wire: syntax,
        scope_wire: scope,
        max_path_bytes: limit,
        declared_path_bytes: 3_u16,
        payload: &[0xFF_u8, 0xFE_u8, 0xFD_u8],
    }));
    let mismatched_principal = Just(encode_raw_store_root_frame(RawStoreRootFrameParams {
        version_wire: v1,
        root_wire: root,
        principal_wire: flip_principal_form(holder_principal_form).wire_code(),
        syntax_wire: syntax,
        scope_wire: scope,
        max_path_bytes: limit,
        declared_path_bytes: valid_len,
        payload: valid_path,
    }));
    let mismatched_descriptor = Just(encode_raw_store_root_frame(RawStoreRootFrameParams {
        version_wire: v1,
        root_wire: root,
        principal_wire: principal,
        syntax_wire: flip_path_syntax(form_descriptor.path_syntax()).wire_code(),
        scope_wire: scope,
        max_path_bytes: limit,
        declared_path_bytes: valid_len,
        payload: valid_path,
    }));
    let invalid_path_bytes = match form_descriptor.path_syntax() {
        PathSyntaxKind::PosixAbsolute => prop_oneof![
            Just(b"".to_vec()),
            Just(b"/".to_vec()),
            Just(b"/ct/..".to_vec()),
            Just(b"relative/path".to_vec()),
            Just(b"/ct/bad\x00path".to_vec()),
        ]
        .boxed(),
        PathSyntaxKind::WindowsAbsolute => prop_oneof![
            Just(b"".to_vec()),
            Just(b"C:\\".to_vec()),
            Just(b"\\\\.\\pipe\\ct".to_vec()),
            Just(b"\\\\srv\\share".to_vec()),
            Just(b"C:\\ct\\bad.".to_vec()),
        ]
        .boxed(),
    }
    .prop_map(move |bad_path| {
        let len_u16 = u16::try_from(bad_path.len()).expect("short invalid path fits u16");
        encode_raw_store_root_frame(RawStoreRootFrameParams {
            version_wire: v1,
            root_wire: root,
            principal_wire: principal,
            syntax_wire: syntax,
            scope_wire: scope,
            max_path_bytes: limit,
            declared_path_bytes: len_u16,
            payload: &bad_path,
        })
    });

    prop_oneof![
        empty_buf,
        oversized_buf,
        bad_version,
        truncated_header,
        bad_header_field,
        bad_payload_len,
        invalid_utf8,
        mismatched_principal,
        mismatched_descriptor,
        invalid_path_bytes,
    ]
    .prop_map(move |encoding| raw_store_root_product(form_descriptor, encoding))
    .boxed()
}
