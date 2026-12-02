#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use encoding::{CanonicalFieldKind, EncodingTypeName};

use super::interface::SolidityLibraryBody;
use super::mock::{
    RenderParamsOverrides, RenderPayloadOverrides, RenderSuccessReturnOverrides,
    SolidityAbiTypeConstructorParamsOverrides, SolidityCompilerVersionOverrides,
    SolidityConstantNameConstructorParamsOverrides, SolidityLibraryNameConstructorParamsOverrides,
    SolidityMemberNameConstructorParamsOverrides, SolidityRecordDeclarationOverrides,
    SolidityRecordDeclarationsConstructorParamsOverrides, SolidityRecordMemberOverrides,
    SolidityRecordMembersConstructorParamsOverrides, SoliditySourceTextOverrides,
    SolidityStringLiteralConstructorParamsOverrides, SolidityTypeNameConstructorParamsOverrides,
    SpdxLicenseIdentifierConstructorParamsOverrides, build_render_deps, build_render_params,
    build_render_payload, build_render_success_return, build_solidity_abi_type,
    build_solidity_compiler_version, build_solidity_constant_name, build_solidity_library_name,
    build_solidity_member_name, build_solidity_record_declaration,
    build_solidity_record_declarations, build_solidity_record_member,
    build_solidity_record_members, build_solidity_source_text, build_solidity_string_literal,
    build_solidity_type_name, build_spdx_license_identifier,
};
use super::render;

/// Contract: the own entry a reference record library renders exactly.
/// Arrange: `build_render_deps` over defaults; `build_render_params` overriding
///   `license` with `build_spdx_license_identifier` over `GPL-3.0+` and
///   `compiler_version` with `build_solidity_compiler_version` over `7`, `28`,
///   and `315`; `build_render_payload` overriding `library_name` with
///   `build_solidity_library_name` over `ReferenceLib` and `body` with
///   `SolidityLibraryBody::Records` over `build_solidity_record_declarations`
///   whose `declarations` is one `build_solidity_record_declaration` overriding
///   `struct_name` with `build_solidity_type_name` over `Reading`, `members`
///   with `build_solidity_record_members` over `build_solidity_record_member`
///   values named `zeta`, `alpha`, and `mid` of the kinds `Text`,
///   `FixedBytes32`, and `Unsigned64`, carrying `build_solidity_abi_type`
///   values over `EncodingTypeName::{String, Bytes32, Uint64}` respectively,
///   `decode_function_name` with `build_solidity_member_name` over
///   `decodeReading`, `path_constant_name` with `build_solidity_constant_name`
///   over `READING_PATH`, and `path` with `build_solidity_string_literal` over
///   `reading.vec`.
/// Act:    `render` over them.
/// Assert: the return equals `Ok(build_render_success_return(..))` whose
///   `source` is `build_solidity_source_text` over the reference text.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str` and `SolidityRecordMember::decodes_into_memory`.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_produces_the_exact_source_of_a_reference_record_library() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(RenderParamsOverrides {
        license: Some(build_spdx_license_identifier(
            SpdxLicenseIdentifierConstructorParamsOverrides {
                text: Some("GPL-3.0+".to_string()),
            },
        )),
        compiler_version: Some(build_solidity_compiler_version(
            SolidityCompilerVersionOverrides {
                major: Some(7),
                minor: Some(28),
                patch: Some(315),
            },
        )),
    });
    let member = |name: &str, kind: CanonicalFieldKind, abi: EncodingTypeName| {
        build_solidity_record_member(SolidityRecordMemberOverrides {
            name: Some(build_solidity_member_name(
                SolidityMemberNameConstructorParamsOverrides {
                    text: Some(name.to_string()),
                },
            )),
            kind: Some(kind),
            abi_type: Some(build_solidity_abi_type(
                SolidityAbiTypeConstructorParamsOverrides { name: Some(abi) },
            )),
        })
    };
    let declaration = build_solidity_record_declaration(SolidityRecordDeclarationOverrides {
        struct_name: Some(build_solidity_type_name(
            SolidityTypeNameConstructorParamsOverrides {
                text: Some("Reading".to_string()),
            },
        )),
        members: Some(build_solidity_record_members(
            SolidityRecordMembersConstructorParamsOverrides {
                members: Some(vec![
                    member("zeta", CanonicalFieldKind::Text, EncodingTypeName::String),
                    member(
                        "alpha",
                        CanonicalFieldKind::FixedBytes32,
                        EncodingTypeName::Bytes32,
                    ),
                    member(
                        "mid",
                        CanonicalFieldKind::Unsigned64,
                        EncodingTypeName::Uint64,
                    ),
                ]),
            },
        )),
        decode_function_name: Some(build_solidity_member_name(
            SolidityMemberNameConstructorParamsOverrides {
                text: Some("decodeReading".to_string()),
            },
        )),
        path_constant_name: Some(build_solidity_constant_name(
            SolidityConstantNameConstructorParamsOverrides {
                text: Some("READING_PATH".to_string()),
            },
        )),
        path: Some(build_solidity_string_literal(
            SolidityStringLiteralConstructorParamsOverrides {
                text: Some("reading.vec".to_string()),
            },
        )),
    });
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![declaration]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let expected = build_render_success_return(RenderSuccessReturnOverrides {
        source: Some(build_solidity_source_text(SoliditySourceTextOverrides {
            text: Some(
                concat!(
                    "// SPDX-License-Identifier: GPL-3.0+\n",
                    "pragma solidity 7.28.315;\n",
                    "\n",
                    "library ReferenceLib {\n",
                    "    enum PrecompileEncoding { Eip196Eip197, Eip2537 }\n",
                    "\n",
                    "    enum DecodeTarget { G1, G2, Scalar }\n",
                    "\n",
                    "    error UnknownPrecompileEncoding(string text);\n",
                    "\n",
                    "    error UnknownDecodeTarget(string text);\n",
                    "\n",
                    "    string internal constant EIP196_EIP197_NAME = \"eip196_eip197\";\n",
                    "    string internal constant EIP2537_NAME = \"eip2537\";\n",
                    "    string internal constant G1_NAME = \"G1\";\n",
                    "    string internal constant G2_NAME = \"G2\";\n",
                    "    string internal constant SCALAR_NAME = \"Scalar\";\n",
                    "\n",
                    "    function precompileEncodingName(PrecompileEncoding value) internal pure returns (string memory) {\n",
                    "        if (value == PrecompileEncoding.Eip196Eip197) {\n",
                    "            return EIP196_EIP197_NAME;\n",
                    "        }\n",
                    "        if (value == PrecompileEncoding.Eip2537) {\n",
                    "            return EIP2537_NAME;\n",
                    "        }\n",
                    "        revert();\n",
                    "    }\n",
                    "\n",
                    "    function admitPrecompileEncoding(string memory text) internal pure returns (PrecompileEncoding) {\n",
                    "        bytes32 spelling = keccak256(bytes(text));\n",
                    "        if (spelling == keccak256(bytes(EIP196_EIP197_NAME))) {\n",
                    "            return PrecompileEncoding.Eip196Eip197;\n",
                    "        }\n",
                    "        if (spelling == keccak256(bytes(EIP2537_NAME))) {\n",
                    "            return PrecompileEncoding.Eip2537;\n",
                    "        }\n",
                    "        revert UnknownPrecompileEncoding(text);\n",
                    "    }\n",
                    "\n",
                    "    function decodeTargetName(DecodeTarget value) internal pure returns (string memory) {\n",
                    "        if (value == DecodeTarget.G1) {\n",
                    "            return G1_NAME;\n",
                    "        }\n",
                    "        if (value == DecodeTarget.G2) {\n",
                    "            return G2_NAME;\n",
                    "        }\n",
                    "        if (value == DecodeTarget.Scalar) {\n",
                    "            return SCALAR_NAME;\n",
                    "        }\n",
                    "        revert();\n",
                    "    }\n",
                    "\n",
                    "    function admitDecodeTarget(string memory text) internal pure returns (DecodeTarget) {\n",
                    "        bytes32 spelling = keccak256(bytes(text));\n",
                    "        if (spelling == keccak256(bytes(G1_NAME))) {\n",
                    "            return DecodeTarget.G1;\n",
                    "        }\n",
                    "        if (spelling == keccak256(bytes(G2_NAME))) {\n",
                    "            return DecodeTarget.G2;\n",
                    "        }\n",
                    "        if (spelling == keccak256(bytes(SCALAR_NAME))) {\n",
                    "            return DecodeTarget.Scalar;\n",
                    "        }\n",
                    "        revert UnknownDecodeTarget(text);\n",
                    "    }\n",
                    "    struct Reading {\n",
                    "        string zeta;\n",
                    "        bytes32 alpha;\n",
                    "        uint64 mid;\n",
                    "    }\n",
                    "\n",
                    "    string internal constant READING_PATH = \"reading.vec\";\n",
                    "\n",
                    "    function decodeReading(bytes memory line) internal pure returns (Reading memory) {\n",
                    "        (string memory zeta, bytes32 alpha, uint64 mid) = abi.decode(line, (string, bytes32, uint64));\n",
                    "        return Reading({zeta: zeta, alpha: alpha, mid: mid});\n",
                    "    }\n",
                    "}\n"
                )
                .to_string(),
            ),
        })),
    });
    assert_eq!(result, Ok(expected));
}
// render_produces_the_exact_source_of_a_reference_record_library

/// Contract: the own entry
///   `render_declares_typed_precompile_encoding_and_decode_target_admissions`.
/// Arrange: `build_render_deps(Default::default())`;
///   `build_render_params(Default::default())`; `build_render_payload`
///   overriding `library_name` with `build_solidity_library_name` over
///   `ReferenceLib` and `body` with `SolidityLibraryBody::Records` over
///   `build_solidity_record_declarations` whose `declarations` is one
///   `build_solidity_record_declaration(Default::default())`.
/// Act:    `render` over them.
/// Assert: the source `text` places the enums, unknown-text errors, spelling
///   constants, and admission functions, each an independent literal, before
///   the first `    struct `.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str` for the default members.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_declares_typed_precompile_encoding_and_decode_target_admissions() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![build_solidity_record_declaration(Default::default())]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    let text = success.source.as_str();
    let Some(struct_offset) = text.find("    struct ") else {
        panic!("the record block is written")
    };
    let mut preceding_offset = 0;
    for literal in [
        "    enum PrecompileEncoding { Eip196Eip197, Eip2537 }",
        "    enum DecodeTarget { G1, G2, Scalar }",
        "    error UnknownPrecompileEncoding(string text);",
        "    error UnknownDecodeTarget(string text);",
        "    string internal constant EIP196_EIP197_NAME = \"eip196_eip197\";",
        "    string internal constant EIP2537_NAME = \"eip2537\";",
        "    string internal constant G1_NAME = \"G1\";",
        "    string internal constant G2_NAME = \"G2\";",
        "    string internal constant SCALAR_NAME = \"Scalar\";",
        "    function precompileEncodingName(PrecompileEncoding value) internal pure returns (string memory) {",
        "    function admitPrecompileEncoding(string memory text) internal pure returns (PrecompileEncoding) {",
        "    function decodeTargetName(DecodeTarget value) internal pure returns (string memory) {",
        "    function admitDecodeTarget(string memory text) internal pure returns (DecodeTarget) {",
    ] {
        let Some(offset) = text.find(literal) else {
            panic!("the typed-admission prelude member is written")
        };
        assert!(offset > preceding_offset);
        assert!(offset < struct_offset);
        preceding_offset = offset;
    }
}
// render_declares_typed_precompile_encoding_and_decode_target_admissions

/// Contract: the own entry
///   `render_admits_each_declared_spelling_by_its_owned_comparison_and_refuses_unknown_text`.
/// Arrange: the same `SolidityLibraryBody::Records` payload over
///   `build_render_deps(Default::default())` and
///   `build_render_params(Default::default())`.
/// Act:    `render` over them.
/// Assert: the source `text`'s `admitPrecompileEncoding` compares
///   `keccak256(bytes(text))` with `EIP196_EIP197_NAME` then `EIP2537_NAME`
///   in declaration order and ends in `revert UnknownPrecompileEncoding(text)`,
///   and its `admitDecodeTarget` compares `keccak256(bytes(text))` with
///   `G1_NAME`, `G2_NAME`, then `SCALAR_NAME` in declaration order and ends in
///   `revert UnknownDecodeTarget(text)`, each an independent literal.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str` for the default members.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_admits_each_declared_spelling_by_its_owned_comparison_and_refuses_unknown_text() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![build_solidity_record_declaration(Default::default())]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    let text = success.source.as_str();
    let Some(precompile_start) = text.find(
        "    function admitPrecompileEncoding(string memory text) internal pure returns (PrecompileEncoding) {",
    ) else {
        panic!("the precompile-encoding admission is written")
    };
    let Some(decode_target_start) = text.find(
        "    function decodeTargetName(DecodeTarget value) internal pure returns (string memory) {",
    ) else {
        panic!("the decode-target name function is written")
    };
    let precompile = &text[precompile_start..decode_target_start];
    assert!(precompile.contains("        bytes32 spelling = keccak256(bytes(text));\n"));
    let Some(precompile_first) =
        precompile.find("        if (spelling == keccak256(bytes(EIP196_EIP197_NAME))) {\n")
    else {
        panic!("the first precompile-encoding comparison is written")
    };
    let Some(precompile_second) =
        precompile.find("        if (spelling == keccak256(bytes(EIP2537_NAME))) {\n")
    else {
        panic!("the second precompile-encoding comparison is written")
    };
    let Some(precompile_refusal) =
        precompile.find("        revert UnknownPrecompileEncoding(text);\n    }\n")
    else {
        panic!("the precompile-encoding refusal ends the admission")
    };
    assert!(precompile_first < precompile_second);
    assert!(precompile_second < precompile_refusal);

    let Some(decode_start) = text.find(
        "    function admitDecodeTarget(string memory text) internal pure returns (DecodeTarget) {",
    ) else {
        panic!("the decode-target admission is written")
    };
    let decode = &text[decode_start..];
    assert!(decode.contains("        bytes32 spelling = keccak256(bytes(text));\n"));
    let Some(decode_first) = decode.find("        if (spelling == keccak256(bytes(G1_NAME))) {\n")
    else {
        panic!("the first decode-target comparison is written")
    };
    let Some(decode_second) = decode.find("        if (spelling == keccak256(bytes(G2_NAME))) {\n")
    else {
        panic!("the second decode-target comparison is written")
    };
    let Some(decode_third) =
        decode.find("        if (spelling == keccak256(bytes(SCALAR_NAME))) {\n")
    else {
        panic!("the third decode-target comparison is written")
    };
    let Some(decode_refusal) = decode.find("        revert UnknownDecodeTarget(text);\n    }\n")
    else {
        panic!("the decode-target refusal ends the admission")
    };
    assert!(decode_first < decode_second);
    assert!(decode_second < decode_third);
    assert!(decode_third < decode_refusal);
}
// render_admits_each_declared_spelling_by_its_owned_comparison_and_refuses_unknown_text

/// Contract: the own entry the struct declares one member line per member in
///   order with the ABI type the member carries.
/// Arrange: `build_render_deps(Default::default())`;
///   `build_render_params(Default::default())`; `build_render_payload`
///   overriding `library_name` with `build_solidity_library_name` over
///   `ReferenceLib` and `body` with `SolidityLibraryBody::Records` over
///   `build_solidity_record_declarations` whose `declarations` is one
///   `build_solidity_record_declaration` overriding `struct_name` with
///   `build_solidity_type_name` over `Reading` and `members` with
///   `build_solidity_record_members` over `build_solidity_record_member` values
///   named `zeta`, `alpha`, and `mid` of the kinds `Text`, `FixedBytes32`, and
///   `Unsigned64`, carrying `build_solidity_abi_type` values over
///   `EncodingTypeName::{Bytes32, String, Uint64}` respectively,
///   kind-mismatched with their spellings.
/// Act:    `render` over them.
/// Assert: the source `text` contains `    struct Reading {` and a newline
///   followed by the member lines `        bytes32 zeta;`,
///   `        string alpha;`, and `        uint64 mid;` in payload order, each
///   followed by a newline and each independently stated, so a type derived
///   from the kind fails.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str`.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_declares_the_struct_with_one_member_line_per_member_in_order() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let member = |name: &str, kind: CanonicalFieldKind, abi: EncodingTypeName| {
        build_solidity_record_member(SolidityRecordMemberOverrides {
            name: Some(build_solidity_member_name(
                SolidityMemberNameConstructorParamsOverrides {
                    text: Some(name.to_string()),
                },
            )),
            kind: Some(kind),
            abi_type: Some(build_solidity_abi_type(
                SolidityAbiTypeConstructorParamsOverrides { name: Some(abi) },
            )),
        })
    };
    let declaration = build_solidity_record_declaration(SolidityRecordDeclarationOverrides {
        struct_name: Some(build_solidity_type_name(
            SolidityTypeNameConstructorParamsOverrides {
                text: Some("Reading".to_string()),
            },
        )),
        members: Some(build_solidity_record_members(
            SolidityRecordMembersConstructorParamsOverrides {
                members: Some(vec![
                    member("zeta", CanonicalFieldKind::Text, EncodingTypeName::Bytes32),
                    member(
                        "alpha",
                        CanonicalFieldKind::FixedBytes32,
                        EncodingTypeName::String,
                    ),
                    member(
                        "mid",
                        CanonicalFieldKind::Unsigned64,
                        EncodingTypeName::Uint64,
                    ),
                ]),
            },
        )),
        ..Default::default()
    });
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![declaration]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    assert!(success.source.as_str().contains(
        "    struct Reading {\n        bytes32 zeta;\n        string alpha;\n        uint64 mid;\n"
    ));
}
// render_declares_the_struct_with_one_member_line_per_member_in_order

/// Contract: the own entry the path constant is a string internal constant.
/// Arrange: `build_render_deps` and `build_render_params` over defaults;
///   `build_render_payload` overriding `library_name` with
///   `build_solidity_library_name` over `ReferenceLib` and `body` with
///   `SolidityLibraryBody::Records` over `build_solidity_record_declarations`
///   whose `declarations` is one `build_solidity_record_declaration` overriding
///   `path_constant_name` with `build_solidity_constant_name` over
///   `READING_PATH` and `path` with `build_solidity_string_literal` over
///   `reading.vec`.
/// Act:    `render` over them.
/// Assert: the source text contains the line
///   `    string internal constant READING_PATH = "reading.vec";` and a newline.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str` for the default members.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_writes_the_path_constant_as_a_string_internal_constant() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let declaration = build_solidity_record_declaration(SolidityRecordDeclarationOverrides {
        path_constant_name: Some(build_solidity_constant_name(
            SolidityConstantNameConstructorParamsOverrides {
                text: Some("READING_PATH".to_string()),
            },
        )),
        path: Some(build_solidity_string_literal(
            SolidityStringLiteralConstructorParamsOverrides {
                text: Some("reading.vec".to_string()),
            },
        )),
        ..Default::default()
    });
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![declaration]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    assert!(
        success
            .source
            .as_str()
            .contains("    string internal constant READING_PATH = \"reading.vec\";\n")
    );
}
// render_writes_the_path_constant_as_a_string_internal_constant

/// Contract: the own entry the decode function takes a bytes memory line.
/// Arrange: `build_render_deps` and `build_render_params` over defaults;
///   `build_render_payload` overriding `library_name` with
///   `build_solidity_library_name` over `ReferenceLib` and `body` with
///   `SolidityLibraryBody::Records` over `build_solidity_record_declarations`
///   whose `declarations` is one `build_solidity_record_declaration` overriding
///   `struct_name` with `build_solidity_type_name` over `Reading` and
///   `decode_function_name` with `build_solidity_member_name` over
///   `decodeReading`.
/// Act:    `render` over them.
/// Assert: the source text contains the line
///   `    function decodeReading(bytes memory line) internal pure returns (Reading memory) {`
///   and a newline.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str` for the default members.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_declares_the_decode_function_over_a_bytes_memory_line() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let declaration = build_solidity_record_declaration(SolidityRecordDeclarationOverrides {
        struct_name: Some(build_solidity_type_name(
            SolidityTypeNameConstructorParamsOverrides {
                text: Some("Reading".to_string()),
            },
        )),
        decode_function_name: Some(build_solidity_member_name(
            SolidityMemberNameConstructorParamsOverrides {
                text: Some("decodeReading".to_string()),
            },
        )),
        ..Default::default()
    });
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![declaration]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    assert!(success.source.as_str().contains(
        "    function decodeReading(bytes memory line) internal pure returns (Reading memory) {\n"
    ));
}
// render_declares_the_decode_function_over_a_bytes_memory_line

/// Contract: the own entry only bytes and string locals are marked memory.
/// Arrange: `build_render_deps(Default::default())`;
///   `build_render_params(Default::default())`; `build_render_payload`
///   overriding `library_name` with `build_solidity_library_name` over
///   `ReferenceLib` and `body` with `SolidityLibraryBody::Records` over
///   `build_solidity_record_declarations` whose `declarations` is one
///   `build_solidity_record_declaration` overriding `members` with
///   `build_solidity_record_members` over `build_solidity_record_member` values
///   named `zeta`, `alpha`, and `mid` of the kinds `Text`, `Bytes`, and
///   `FixedBytes32`, carrying `build_solidity_abi_type` values over
///   `EncodingTypeName::{String, Bytes, Bytes32}` respectively.
/// Act:    `render` over them.
/// Assert: the source `text` contains
///   `(string memory zeta, bytes memory alpha, bytes32 mid)`, independently
///   stated.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str` and `SolidityRecordMember::decodes_into_memory`.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_marks_only_bytes_and_string_locals_as_memory() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let member = |name: &str, kind: CanonicalFieldKind, abi: EncodingTypeName| {
        build_solidity_record_member(SolidityRecordMemberOverrides {
            name: Some(build_solidity_member_name(
                SolidityMemberNameConstructorParamsOverrides {
                    text: Some(name.to_string()),
                },
            )),
            kind: Some(kind),
            abi_type: Some(build_solidity_abi_type(
                SolidityAbiTypeConstructorParamsOverrides { name: Some(abi) },
            )),
        })
    };
    let declaration = build_solidity_record_declaration(SolidityRecordDeclarationOverrides {
        members: Some(build_solidity_record_members(
            SolidityRecordMembersConstructorParamsOverrides {
                members: Some(vec![
                    member("zeta", CanonicalFieldKind::Text, EncodingTypeName::String),
                    member("alpha", CanonicalFieldKind::Bytes, EncodingTypeName::Bytes),
                    member(
                        "mid",
                        CanonicalFieldKind::FixedBytes32,
                        EncodingTypeName::Bytes32,
                    ),
                ]),
            },
        )),
        ..Default::default()
    });
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![declaration]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    assert!(
        success
            .source
            .as_str()
            .contains("(string memory zeta, bytes memory alpha, bytes32 mid)")
    );
}
// render_marks_only_bytes_and_string_locals_as_memory

/// Contract: the own entry the decode call lists the members' ABI types in
///   member order.
/// Arrange: `build_render_deps(Default::default())`;
///   `build_render_params(Default::default())`; `build_render_payload`
///   overriding `library_name` with `build_solidity_library_name` over
///   `ReferenceLib` and `body` with `SolidityLibraryBody::Records` over
///   `build_solidity_record_declarations` whose `declarations` is one
///   `build_solidity_record_declaration` overriding `members` with
///   `build_solidity_record_members` over `build_solidity_record_member` values
///   named `zeta`, `alpha`, and `mid` of the kinds `Text`, `FixedBytes32`, and
///   `Unsigned64`, carrying `build_solidity_abi_type` values over
///   `EncodingTypeName::{Bytes32, String, Uint64}` respectively.
/// Act:    `render` over them.
/// Assert: the source `text` contains
///   `) = abi.decode(line, (bytes32, string, uint64));` and a newline,
///   independently stated.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str`.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_decodes_the_line_over_the_members_abi_types_in_member_order() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let member = |name: &str, kind: CanonicalFieldKind, abi: EncodingTypeName| {
        build_solidity_record_member(SolidityRecordMemberOverrides {
            name: Some(build_solidity_member_name(
                SolidityMemberNameConstructorParamsOverrides {
                    text: Some(name.to_string()),
                },
            )),
            kind: Some(kind),
            abi_type: Some(build_solidity_abi_type(
                SolidityAbiTypeConstructorParamsOverrides { name: Some(abi) },
            )),
        })
    };
    let declaration = build_solidity_record_declaration(SolidityRecordDeclarationOverrides {
        members: Some(build_solidity_record_members(
            SolidityRecordMembersConstructorParamsOverrides {
                members: Some(vec![
                    member("zeta", CanonicalFieldKind::Text, EncodingTypeName::Bytes32),
                    member(
                        "alpha",
                        CanonicalFieldKind::FixedBytes32,
                        EncodingTypeName::String,
                    ),
                    member(
                        "mid",
                        CanonicalFieldKind::Unsigned64,
                        EncodingTypeName::Uint64,
                    ),
                ]),
            },
        )),
        ..Default::default()
    });
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![declaration]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    assert!(
        success
            .source
            .as_str()
            .contains(") = abi.decode(line, (bytes32, string, uint64));\n")
    );
}
// render_decodes_the_line_over_the_members_abi_types_in_member_order

/// Contract: the own entry the return builds the struct with named arguments.
/// Arrange: `build_render_deps` and `build_render_params` over defaults;
///   `build_render_payload` overriding `library_name` with
///   `build_solidity_library_name` over `ReferenceLib` and `body` with
///   `SolidityLibraryBody::Records` over `build_solidity_record_declarations`
///   whose `declarations` is one `build_solidity_record_declaration` overriding
///   `struct_name` with `build_solidity_type_name` over `Reading` and `members`
///   with `build_solidity_record_members` over `build_solidity_record_member`
///   values named `zeta` of `Text`, `alpha` of `FixedBytes32`, and `mid` of
///   `Unsigned64`.
/// Act:    `render` over them.
/// Assert: the source text contains the line
///   `        return Reading({zeta: zeta, alpha: alpha, mid: mid});` and a
///   newline.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str`.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_returns_the_struct_built_with_named_arguments() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let member = |name: &str, kind: CanonicalFieldKind| {
        build_solidity_record_member(SolidityRecordMemberOverrides {
            name: Some(build_solidity_member_name(
                SolidityMemberNameConstructorParamsOverrides {
                    text: Some(name.to_string()),
                },
            )),
            kind: Some(kind),
            ..Default::default()
        })
    };
    let declaration = build_solidity_record_declaration(SolidityRecordDeclarationOverrides {
        struct_name: Some(build_solidity_type_name(
            SolidityTypeNameConstructorParamsOverrides {
                text: Some("Reading".to_string()),
            },
        )),
        members: Some(build_solidity_record_members(
            SolidityRecordMembersConstructorParamsOverrides {
                members: Some(vec![
                    member("zeta", CanonicalFieldKind::Text),
                    member("alpha", CanonicalFieldKind::FixedBytes32),
                    member("mid", CanonicalFieldKind::Unsigned64),
                ]),
            },
        )),
        ..Default::default()
    });
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![declaration]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    assert!(
        success
            .source
            .as_str()
            .contains("        return Reading({zeta: zeta, alpha: alpha, mid: mid});\n")
    );
}
// render_returns_the_struct_built_with_named_arguments

/// Contract: the own entry the first record block has no leading separator.
/// Arrange: `build_render_deps(Default::default())`;
///   `build_render_params(Default::default())`; `build_render_payload`
///   overriding `library_name` with `build_solidity_library_name` over
///   `ReferenceLib` and `body` with `SolidityLibraryBody::Records` over
///   `build_solidity_record_declarations` whose `declarations` is one
///   `build_solidity_record_declaration(Default::default())`.
/// Act:    `render` over them.
/// Assert: the source `text` contains `library ReferenceLib {` and a newline
///   followed by `    enum PrecompileEncoding { Eip196Eip197, Eip2537 }`, and
///   the first `    struct ` follows the typed-admission prelude rather than
///   the library line.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str` for the default members.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_writes_the_first_record_block_without_a_leading_separator() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![build_solidity_record_declaration(Default::default())]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    let text = success.source.as_str();
    assert!(
        text.contains(
            "library ReferenceLib {\n    enum PrecompileEncoding { Eip196Eip197, Eip2537 }"
        )
    );
    let Some(library_offset) = text.find("library ReferenceLib {\n") else {
        panic!("the library declaration is written")
    };
    let Some(prelude_end_offset) = text.find("        revert UnknownDecodeTarget(text);\n    }\n")
    else {
        panic!("the typed-admission prelude is written")
    };
    let Some(struct_offset) = text.find("    struct ") else {
        panic!("the first record block is written")
    };
    assert!(library_offset < prelude_end_offset);
    assert!(prelude_end_offset < struct_offset);
}
// render_writes_the_first_record_block_without_a_leading_separator

/// Contract: the own entry record declarations are separated by one empty line.
/// Arrange: `build_render_deps` and `build_render_params` over defaults;
///   `build_render_payload` overriding `library_name` with
///   `build_solidity_library_name` over `ReferenceLib` and `body` with
///   `SolidityLibraryBody::Records` over `build_solidity_record_declarations`
///   whose `declarations` are two `build_solidity_record_declaration` values,
///   the first overriding `struct_name` with `build_solidity_type_name` over
///   `Beta`, `decode_function_name` over `decodeBeta`, `path_constant_name`
///   over `BETA_PATH`, and `path` over `beta.vec`, the second overriding the
///   same slots with `Alpha`, `decodeAlpha`, `ALPHA_PATH`, and `alpha.vec`,
///   each through its name or literal builder.
/// Act:    `render` over them.
/// Assert: the source text contains `    }` and a newline, one empty line, and
///   `    struct Alpha {` and a newline in direct succession.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str` for each declaration's default members.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_separates_record_declarations_by_one_empty_line() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let declaration = |struct_name: &str, decode: &str, path_constant: &str, path: &str| {
        build_solidity_record_declaration(SolidityRecordDeclarationOverrides {
            struct_name: Some(build_solidity_type_name(
                SolidityTypeNameConstructorParamsOverrides {
                    text: Some(struct_name.to_string()),
                },
            )),
            decode_function_name: Some(build_solidity_member_name(
                SolidityMemberNameConstructorParamsOverrides {
                    text: Some(decode.to_string()),
                },
            )),
            path_constant_name: Some(build_solidity_constant_name(
                SolidityConstantNameConstructorParamsOverrides {
                    text: Some(path_constant.to_string()),
                },
            )),
            path: Some(build_solidity_string_literal(
                SolidityStringLiteralConstructorParamsOverrides {
                    text: Some(path.to_string()),
                },
            )),
            ..Default::default()
        })
    };
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![
                        declaration("Beta", "decodeBeta", "BETA_PATH", "beta.vec"),
                        declaration("Alpha", "decodeAlpha", "ALPHA_PATH", "alpha.vec"),
                    ]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    assert!(
        success
            .source
            .as_str()
            .contains("    }\n\n    struct Alpha {\n")
    );
}
// render_separates_record_declarations_by_one_empty_line

/// Contract: the own entry record declarations follow payload order.
/// Arrange: the same two declarations as the separation block, `Beta` then
///   `Alpha`, in `build_render_payload` over `build_render_deps` and
///   `build_render_params` over defaults.
/// Act:    `render` over them.
/// Assert: the offset of `struct Beta` in the source text is lower than the
///   offset of `struct Alpha`.
/// Boundary: `render` over the records body, running the real
///   `SolidityAbiType::as_str` for each declaration's default members.
/// Mocked: nothing, because the chain has no outer-edge collaborator.
#[test]
fn render_writes_record_declarations_in_payload_order() {
    // Arrange
    let deps = build_render_deps(Default::default());
    let params = build_render_params(Default::default());
    let declaration = |struct_name: &str, decode: &str, path_constant: &str, path: &str| {
        build_solidity_record_declaration(SolidityRecordDeclarationOverrides {
            struct_name: Some(build_solidity_type_name(
                SolidityTypeNameConstructorParamsOverrides {
                    text: Some(struct_name.to_string()),
                },
            )),
            decode_function_name: Some(build_solidity_member_name(
                SolidityMemberNameConstructorParamsOverrides {
                    text: Some(decode.to_string()),
                },
            )),
            path_constant_name: Some(build_solidity_constant_name(
                SolidityConstantNameConstructorParamsOverrides {
                    text: Some(path_constant.to_string()),
                },
            )),
            path: Some(build_solidity_string_literal(
                SolidityStringLiteralConstructorParamsOverrides {
                    text: Some(path.to_string()),
                },
            )),
            ..Default::default()
        })
    };
    let payload = build_render_payload(RenderPayloadOverrides {
        library_name: Some(build_solidity_library_name(
            SolidityLibraryNameConstructorParamsOverrides {
                text: Some("ReferenceLib".to_string()),
            },
        )),
        body: Some(SolidityLibraryBody::Records(
            build_solidity_record_declarations(
                SolidityRecordDeclarationsConstructorParamsOverrides {
                    declarations: Some(vec![
                        declaration("Beta", "decodeBeta", "BETA_PATH", "beta.vec"),
                        declaration("Alpha", "decodeAlpha", "ALPHA_PATH", "alpha.vec"),
                    ]),
                },
            ),
        )),
    });

    // Act
    let result = render(&deps, params, payload);

    // Assert
    let success = result.expect("the payload renders");
    let text = success.source.as_str();
    let Some(beta_offset) = text.find("struct Beta") else {
        panic!("the first block is written")
    };
    let Some(alpha_offset) = text.find("struct Alpha") else {
        panic!("the second block is written")
    };
    assert!(beta_offset < alpha_offset);
}
// render_writes_record_declarations_in_payload_order
