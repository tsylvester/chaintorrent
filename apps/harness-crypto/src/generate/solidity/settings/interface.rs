use std::collections::BTreeMap;
use std::path::PathBuf;

use chain_forms::ChainFormsIdentifier;
use encoding::EncodingIdentifier;

use super::super::super::factory::provides::{
    ContractSuiteIdentifier, GENERATE_INTERFACE_VERSION, GenerateConcrete, GenerateDeclaration,
    GenerateSettingIdentifier, SettingBounds, SettingDisposition, SettingStatement, SettingVersion,
    VectorKind, VectorKindDeclaration, VectorKindSizing,
};
use super::super::render::provides::{
    SolidityCompilerVersion, SolidityConstantName, SolidityConstantNameTryNewErrorReturn,
    SolidityLibraryName, SolidityLibraryNameTryNewErrorReturn, SolidityMemberName,
    SolidityMemberNameTryNewErrorReturn, SolidityTypeName, SolidityTypeNameTryNewErrorReturn,
    SpdxLicenseIdentifier, SpdxLicenseIdentifierTryNewErrorReturn,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedFileName {
    pub(super) text: String,
}

pub struct GeneratedFileNameConstructorParams {
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeneratedFileNameTryNewErrorReturn {
    Empty,
    Reserved,
    InvalidCharacter { index: usize, byte: u8 },
}

pub type GeneratedFileNameTryNewReturn =
    Result<GeneratedFileName, GeneratedFileNameTryNewErrorReturn>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedDirectory {
    pub(super) segments: Vec<GeneratedFileName>,
}

pub struct GeneratedDirectoryConstructorParams {
    pub segments: Vec<GeneratedFileName>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeneratedDirectoryTryNewErrorReturn {
    Empty,
}

pub type GeneratedDirectoryTryNewReturn =
    Result<GeneratedDirectory, GeneratedDirectoryTryNewErrorReturn>;

pub const SOLIDITY_VECTOR_KINDS: &'static [VectorKind] = &[
    VectorKind::G1Addition,
    VectorKind::G1Multiplication,
    VectorKind::PairingCheck,
    VectorKind::G2Addition,
    VectorKind::G1MultiScalarMultiplication,
    VectorKind::G2MultiScalarMultiplication,
    VectorKind::DecodeRejection,
    VectorKind::HashToScalar,
    VectorKind::IdentityMapping,
    VectorKind::Possession,
    VectorKind::Challenge,
    VectorKind::MintProof,
    VectorKind::TransferProof,
    VectorKind::CellValues,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolidityVectorKindNames {
    pub file_name: GeneratedFileName,
    pub struct_name: SolidityTypeName,
    pub decode_function_name: SolidityMemberName,
    pub path_constant_name: SolidityConstantName,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolidityVectorKindSettings {
    pub kind: VectorKind,
    pub names: SolidityVectorKindNames,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolidityLibraryNames {
    pub file_name: GeneratedFileName,
    pub library_name: SolidityLibraryName,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolidityGenerateSettings {
    pub kinds: Vec<SolidityVectorKindSettings>,
    pub constants_library: SolidityLibraryNames,
    pub records_library: SolidityLibraryNames,
    pub foundry_root: PathBuf,
    pub generated_directory: GeneratedDirectory,
    pub compiler_version: SolidityCompilerVersion,
    pub license: SpdxLicenseIdentifier,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolidityVectorKindNamesDocument {
    pub file: Option<String>,
    pub struct_name: Option<String>,
    pub decode_function: Option<String>,
    pub path_constant: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolidityLibraryNamesDocument {
    pub file: Option<String>,
    pub library: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolidityGenerateSettingsDocument {
    pub kinds: Option<BTreeMap<String, SolidityVectorKindNamesDocument>>,
    pub constants_library: Option<SolidityLibraryNamesDocument>,
    pub records_library: Option<SolidityLibraryNamesDocument>,
    pub foundry_root: Option<String>,
    pub generated_directory: Option<Vec<String>>,
    pub compiler_version: Option<String>,
    pub license: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SolidityGenerateSettingsDocumentErrorReturn {
    NotATable { path: String },
    UnknownKey { path: String, key: String },
    NotText { path: String },
    NotTextList { path: String },
}

pub type SolidityGenerateSettingsDocumentTryFromReturn =
    Result<SolidityGenerateSettingsDocument, SolidityGenerateSettingsDocumentErrorReturn>;

pub struct AdmitSolidityGenerateSettingsDeps<'a> {
    pub declaration: &'a GenerateDeclaration,
}

pub struct AdmitSolidityGenerateSettingsParams;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitSolidityGenerateSettingsPayload {
    pub document: SolidityGenerateSettingsDocument,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitSolidityGenerateSettingsSuccessReturn {
    pub settings: SolidityGenerateSettings,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitSolidityGenerateSettingsErrorReturn {
    UnknownKind {
        text: String,
    },
    UndeclaredSetting {
        setting: GenerateSettingIdentifier,
    },
    FixedSetting {
        setting: GenerateSettingIdentifier,
        supplied: String,
    },
    OutOfBounds {
        setting: GenerateSettingIdentifier,
        supplied: String,
    },
    CompilerVersionParts {
        setting: GenerateSettingIdentifier,
        text: String,
    },
    CompilerVersionPart {
        setting: GenerateSettingIdentifier,
        index: usize,
        text: String,
    },
    FileName {
        setting: GenerateSettingIdentifier,
        error: GeneratedFileNameTryNewErrorReturn,
    },
    TypeName {
        setting: GenerateSettingIdentifier,
        error: SolidityTypeNameTryNewErrorReturn,
    },
    MemberName {
        setting: GenerateSettingIdentifier,
        error: SolidityMemberNameTryNewErrorReturn,
    },
    ConstantName {
        setting: GenerateSettingIdentifier,
        error: SolidityConstantNameTryNewErrorReturn,
    },
    LibraryName {
        setting: GenerateSettingIdentifier,
        error: SolidityLibraryNameTryNewErrorReturn,
    },
    DirectorySegment {
        index: usize,
        error: GeneratedFileNameTryNewErrorReturn,
    },
    Directory {
        error: GeneratedDirectoryTryNewErrorReturn,
    },
    License {
        error: SpdxLicenseIdentifierTryNewErrorReturn,
    },
}

pub type AdmitSolidityGenerateSettingsReturn =
    Result<AdmitSolidityGenerateSettingsSuccessReturn, AdmitSolidityGenerateSettingsErrorReturn>;

pub type AdmitSolidityGenerateSettingsFn<'a> = fn(
    &AdmitSolidityGenerateSettingsDeps<'a>,
    AdmitSolidityGenerateSettingsParams,
    AdmitSolidityGenerateSettingsPayload,
) -> AdmitSolidityGenerateSettingsReturn;

const SOLIDITY_VECTOR_KIND_DECLARATIONS: &'static [VectorKindDeclaration] = &[
    VectorKindDeclaration {
        kind: VectorKind::G1Addition,
        sizing: VectorKindSizing::Drawn,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::G1Multiplication,
        sizing: VectorKindSizing::Drawn,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::PairingCheck,
        sizing: VectorKindSizing::Drawn,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::G2Addition,
        sizing: VectorKindSizing::Drawn,
        requires_second_group_arithmetic: true,
    },
    VectorKindDeclaration {
        kind: VectorKind::G1MultiScalarMultiplication,
        sizing: VectorKindSizing::DrawnTerms,
        requires_second_group_arithmetic: true,
    },
    VectorKindDeclaration {
        kind: VectorKind::G2MultiScalarMultiplication,
        sizing: VectorKindSizing::DrawnTerms,
        requires_second_group_arithmetic: true,
    },
    VectorKindDeclaration {
        kind: VectorKind::DecodeRejection,
        sizing: VectorKindSizing::Enumerated,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::HashToScalar,
        sizing: VectorKindSizing::DrawnMessages,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::IdentityMapping,
        sizing: VectorKindSizing::OverConfiguredInputs,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::Possession,
        sizing: VectorKindSizing::Drawn,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::Challenge,
        sizing: VectorKindSizing::Drawn,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::MintProof,
        sizing: VectorKindSizing::Drawn,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::TransferProof,
        sizing: VectorKindSizing::Drawn,
        requires_second_group_arithmetic: false,
    },
    VectorKindDeclaration {
        kind: VectorKind::CellValues,
        sizing: VectorKindSizing::Enumerated,
        requires_second_group_arithmetic: false,
    },
];

const fn unbounded(setting: GenerateSettingIdentifier, default: &'static str) -> SettingStatement {
    SettingStatement {
        setting,
        disposition: SettingDisposition::Settable {
            bounds: SettingBounds::Unbounded,
            default,
        },
    }
}

const SOLIDITY_SETTING_STATEMENTS: &'static [SettingStatement] = &[
    SettingStatement {
        setting: GenerateSettingIdentifier::CompilerVersion,
        disposition: SettingDisposition::Settable {
            bounds: SettingBounds::VersionWithin {
                at_least: SettingVersion {
                    major: 0,
                    minor: 8,
                    patch: 38,
                },
                below: SettingVersion {
                    major: 0,
                    minor: 9,
                    patch: 0,
                },
            },
            default: "0.8.38",
        },
    },
    unbounded(GenerateSettingIdentifier::License, "UNLICENSED"),
    unbounded(GenerateSettingIdentifier::FoundryRoot, "contracts/evm"),
    unbounded(GenerateSettingIdentifier::GeneratedDirectory, "generated"),
    unbounded(
        GenerateSettingIdentifier::ConstantsLibraryFile,
        "Constants.sol",
    ),
    unbounded(
        GenerateSettingIdentifier::ConstantsLibraryLibrary,
        "Constants",
    ),
    unbounded(
        GenerateSettingIdentifier::RecordsLibraryFile,
        "VectorRecords.sol",
    ),
    unbounded(
        GenerateSettingIdentifier::RecordsLibraryLibrary,
        "VectorRecords",
    ),
    unbounded(GenerateSettingIdentifier::G1AdditionFile, "g1_addition.txt"),
    unbounded(
        GenerateSettingIdentifier::G1AdditionStructName,
        "G1AdditionVector",
    ),
    unbounded(
        GenerateSettingIdentifier::G1AdditionDecodeFunction,
        "decodeG1Addition",
    ),
    unbounded(
        GenerateSettingIdentifier::G1AdditionPathConstant,
        "G1_ADDITION_PATH",
    ),
    unbounded(
        GenerateSettingIdentifier::G1MultiplicationFile,
        "g1_multiplication.txt",
    ),
    unbounded(
        GenerateSettingIdentifier::G1MultiplicationStructName,
        "G1MultiplicationVector",
    ),
    unbounded(
        GenerateSettingIdentifier::G1MultiplicationDecodeFunction,
        "decodeG1Multiplication",
    ),
    unbounded(
        GenerateSettingIdentifier::G1MultiplicationPathConstant,
        "G1_MULTIPLICATION_PATH",
    ),
    unbounded(
        GenerateSettingIdentifier::PairingCheckFile,
        "pairing_check.txt",
    ),
    unbounded(
        GenerateSettingIdentifier::PairingCheckStructName,
        "PairingCheckVector",
    ),
    unbounded(
        GenerateSettingIdentifier::PairingCheckDecodeFunction,
        "decodePairingCheck",
    ),
    unbounded(
        GenerateSettingIdentifier::PairingCheckPathConstant,
        "PAIRING_CHECK_PATH",
    ),
    unbounded(GenerateSettingIdentifier::G2AdditionFile, "g2_addition.txt"),
    unbounded(
        GenerateSettingIdentifier::G2AdditionStructName,
        "G2AdditionVector",
    ),
    unbounded(
        GenerateSettingIdentifier::G2AdditionDecodeFunction,
        "decodeG2Addition",
    ),
    unbounded(
        GenerateSettingIdentifier::G2AdditionPathConstant,
        "G2_ADDITION_PATH",
    ),
    unbounded(
        GenerateSettingIdentifier::G1MultiScalarMultiplicationFile,
        "g1_multi_scalar_multiplication.txt",
    ),
    unbounded(
        GenerateSettingIdentifier::G1MultiScalarMultiplicationStructName,
        "G1MultiScalarMultiplicationVector",
    ),
    unbounded(
        GenerateSettingIdentifier::G1MultiScalarMultiplicationDecodeFunction,
        "decodeG1MultiScalarMultiplication",
    ),
    unbounded(
        GenerateSettingIdentifier::G1MultiScalarMultiplicationPathConstant,
        "G1_MULTI_SCALAR_MULTIPLICATION_PATH",
    ),
    unbounded(
        GenerateSettingIdentifier::G2MultiScalarMultiplicationFile,
        "g2_multi_scalar_multiplication.txt",
    ),
    unbounded(
        GenerateSettingIdentifier::G2MultiScalarMultiplicationStructName,
        "G2MultiScalarMultiplicationVector",
    ),
    unbounded(
        GenerateSettingIdentifier::G2MultiScalarMultiplicationDecodeFunction,
        "decodeG2MultiScalarMultiplication",
    ),
    unbounded(
        GenerateSettingIdentifier::G2MultiScalarMultiplicationPathConstant,
        "G2_MULTI_SCALAR_MULTIPLICATION_PATH",
    ),
    unbounded(
        GenerateSettingIdentifier::DecodeRejectionFile,
        "decode_rejection.txt",
    ),
    unbounded(
        GenerateSettingIdentifier::DecodeRejectionStructName,
        "DecodeRejectionVector",
    ),
    unbounded(
        GenerateSettingIdentifier::DecodeRejectionDecodeFunction,
        "decodeDecodeRejection",
    ),
    unbounded(
        GenerateSettingIdentifier::DecodeRejectionPathConstant,
        "DECODE_REJECTION_PATH",
    ),
    unbounded(
        GenerateSettingIdentifier::HashToScalarFile,
        "hash_to_scalar.txt",
    ),
    unbounded(
        GenerateSettingIdentifier::HashToScalarStructName,
        "HashToScalarVector",
    ),
    unbounded(
        GenerateSettingIdentifier::HashToScalarDecodeFunction,
        "decodeHashToScalar",
    ),
    unbounded(
        GenerateSettingIdentifier::HashToScalarPathConstant,
        "HASH_TO_SCALAR_PATH",
    ),
    unbounded(
        GenerateSettingIdentifier::IdentityMappingFile,
        "identity_mapping.txt",
    ),
    unbounded(
        GenerateSettingIdentifier::IdentityMappingStructName,
        "IdentityMappingVector",
    ),
    unbounded(
        GenerateSettingIdentifier::IdentityMappingDecodeFunction,
        "decodeIdentityMapping",
    ),
    unbounded(
        GenerateSettingIdentifier::IdentityMappingPathConstant,
        "IDENTITY_MAPPING_PATH",
    ),
    unbounded(GenerateSettingIdentifier::PossessionFile, "possession.txt"),
    unbounded(
        GenerateSettingIdentifier::PossessionStructName,
        "PossessionVector",
    ),
    unbounded(
        GenerateSettingIdentifier::PossessionDecodeFunction,
        "decodePossession",
    ),
    unbounded(
        GenerateSettingIdentifier::PossessionPathConstant,
        "POSSESSION_PATH",
    ),
    unbounded(GenerateSettingIdentifier::ChallengeFile, "challenge.txt"),
    unbounded(
        GenerateSettingIdentifier::ChallengeStructName,
        "ChallengeVector",
    ),
    unbounded(
        GenerateSettingIdentifier::ChallengeDecodeFunction,
        "decodeChallenge",
    ),
    unbounded(
        GenerateSettingIdentifier::ChallengePathConstant,
        "CHALLENGE_PATH",
    ),
    unbounded(GenerateSettingIdentifier::MintProofFile, "mint_proof.txt"),
    unbounded(
        GenerateSettingIdentifier::MintProofStructName,
        "MintProofVector",
    ),
    unbounded(
        GenerateSettingIdentifier::MintProofDecodeFunction,
        "decodeMintProof",
    ),
    unbounded(
        GenerateSettingIdentifier::MintProofPathConstant,
        "MINT_PROOF_PATH",
    ),
    unbounded(
        GenerateSettingIdentifier::TransferProofFile,
        "transfer_proof.txt",
    ),
    unbounded(
        GenerateSettingIdentifier::TransferProofStructName,
        "TransferProofVector",
    ),
    unbounded(
        GenerateSettingIdentifier::TransferProofDecodeFunction,
        "decodeTransferProof",
    ),
    unbounded(
        GenerateSettingIdentifier::TransferProofPathConstant,
        "TRANSFER_PROOF_PATH",
    ),
    unbounded(GenerateSettingIdentifier::CellValuesFile, "cell_values.txt"),
    unbounded(
        GenerateSettingIdentifier::CellValuesStructName,
        "CellValuesVector",
    ),
    unbounded(
        GenerateSettingIdentifier::CellValuesDecodeFunction,
        "decodeCellValues",
    ),
    unbounded(
        GenerateSettingIdentifier::CellValuesPathConstant,
        "CELL_VALUES_PATH",
    ),
];

pub(crate) const SOLIDITY_GENERATE_DECLARATION: GenerateDeclaration = GenerateDeclaration {
    concrete: GenerateConcrete::Solidity,
    kinds: SOLIDITY_VECTOR_KIND_DECLARATIONS,
    adapter_version: 1,
    interface_version: GENERATE_INTERFACE_VERSION,
    encoding_identifier: EncodingIdentifier::EthereumAbiV1,
    chain_forms_identifier: ChainFormsIdentifier::EvmV1,
    contract_suite: ContractSuiteIdentifier::Evm,
    settings: SOLIDITY_SETTING_STATEMENTS,
};
