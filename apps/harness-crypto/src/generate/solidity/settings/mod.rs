#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::str::FromStr;

use serde_json::{Map, Value};

use self::interface::{
    AdmitSolidityGenerateSettingsDeps, AdmitSolidityGenerateSettingsErrorReturn,
    AdmitSolidityGenerateSettingsParams, AdmitSolidityGenerateSettingsPayload,
    AdmitSolidityGenerateSettingsReturn, AdmitSolidityGenerateSettingsSuccessReturn,
    GeneratedDirectory, GeneratedDirectoryConstructorParams, GeneratedDirectoryTryNewErrorReturn,
    GeneratedDirectoryTryNewReturn, GeneratedFileName, GeneratedFileNameConstructorParams,
    GeneratedFileNameTryNewErrorReturn, GeneratedFileNameTryNewReturn, SolidityGenerateSettings,
    SolidityGenerateSettingsDocument, SolidityGenerateSettingsDocumentErrorReturn,
    SolidityGenerateSettingsDocumentTryFromReturn, SolidityLibraryNames,
    SolidityLibraryNamesDocument, SolidityVectorKindNames, SolidityVectorKindNamesDocument,
    SolidityVectorKindSettings,
};
use super::super::factory::provides::{
    GenerateDeclaration, GenerateSettingIdentifier, SettingBounds, SettingDisposition,
    SettingStatement, SettingVersion, VectorKind, VectorKindConstructorParams,
};
use super::render::provides::{
    SolidityCompilerVersion, SolidityConstantName, SolidityConstantNameConstructorParams,
    SolidityLibraryName, SolidityLibraryNameConstructorParams, SolidityMemberName,
    SolidityMemberNameConstructorParams, SolidityTypeName, SolidityTypeNameConstructorParams,
    SpdxLicenseIdentifier, SpdxLicenseIdentifierConstructorParams,
};

impl GeneratedFileName {
    pub fn try_new(params: GeneratedFileNameConstructorParams) -> GeneratedFileNameTryNewReturn {
        let bytes = params.text.as_bytes();
        if bytes.is_empty() {
            return Err(GeneratedFileNameTryNewErrorReturn::Empty);
        }
        for (index, byte) in bytes.iter().copied().enumerate() {
            let admitted = matches!(
                byte,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'
            );
            if !admitted {
                return Err(GeneratedFileNameTryNewErrorReturn::InvalidCharacter { index, byte });
            }
        }
        if params.text == "." || params.text == ".." {
            return Err(GeneratedFileNameTryNewErrorReturn::Reserved);
        }
        Ok(GeneratedFileName { text: params.text })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl GeneratedDirectory {
    pub fn try_new(params: GeneratedDirectoryConstructorParams) -> GeneratedDirectoryTryNewReturn {
        if params.segments.is_empty() {
            return Err(GeneratedDirectoryTryNewErrorReturn::Empty);
        }
        Ok(GeneratedDirectory {
            segments: params.segments,
        })
    }

    pub fn segments(&self) -> &[GeneratedFileName] {
        &self.segments
    }
}

fn is_top_level_key(key: &str) -> bool {
    matches!(
        key,
        "kinds"
            | "constants_library"
            | "records_library"
            | "foundry_root"
            | "generated_directory"
            | "compiler_version"
            | "license"
    )
}

fn is_kind_names_key(key: &str) -> bool {
    matches!(
        key,
        "file" | "struct_name" | "decode_function" | "path_constant"
    )
}

fn is_library_names_key(key: &str) -> bool {
    matches!(key, "file" | "library")
}

fn document_text_field(
    table: &Map<String, Value>,
    key: &str,
    path: String,
) -> Result<Option<String>, SolidityGenerateSettingsDocumentErrorReturn> {
    match table.get(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(SolidityGenerateSettingsDocumentErrorReturn::NotText { path }),
    }
}

fn library_names_document(
    value: Option<&Value>,
    path: &str,
) -> Result<Option<SolidityLibraryNamesDocument>, SolidityGenerateSettingsDocumentErrorReturn> {
    let table = match value {
        None => return Ok(None),
        Some(Value::Object(table)) => table,
        Some(_) => {
            return Err(SolidityGenerateSettingsDocumentErrorReturn::NotATable {
                path: path.to_string(),
            });
        }
    };
    if let Some(unknown) = table.keys().filter(|key| !is_library_names_key(key)).min() {
        return Err(SolidityGenerateSettingsDocumentErrorReturn::UnknownKey {
            path: path.to_string(),
            key: unknown.clone(),
        });
    }
    Ok(Some(SolidityLibraryNamesDocument {
        file: document_text_field(table, "file", format!("{path}.file"))?,
        library: document_text_field(table, "library", format!("{path}.library"))?,
    }))
}

impl TryFrom<serde_json::Value> for SolidityGenerateSettingsDocument {
    type Error = SolidityGenerateSettingsDocumentErrorReturn;

    fn try_from(value: serde_json::Value) -> SolidityGenerateSettingsDocumentTryFromReturn {
        let fields = match value {
            serde_json::Value::Object(fields) => fields,
            _ => {
                return Err(Self::Error::NotATable {
                    path: String::new(),
                });
            }
        };
        if let Some(key) = fields.keys().filter(|key| !is_top_level_key(key)).min() {
            return Err(Self::Error::UnknownKey {
                path: String::new(),
                key: key.clone(),
            });
        }
        let kinds = match fields.get("kinds") {
            None => None,
            Some(serde_json::Value::Object(table)) => {
                let mut entries: Vec<(&String, &serde_json::Value)> = table.iter().collect();
                entries.sort_by(|left, right| left.0.cmp(right.0));
                let mut admitted = BTreeMap::new();
                for (key, entry) in entries {
                    let path = format!("kinds.{key}");
                    let names = match entry {
                        serde_json::Value::Object(names) => names,
                        _ => return Err(Self::Error::NotATable { path }),
                    };
                    if let Some(unknown) = names.keys().filter(|key| !is_kind_names_key(key)).min()
                    {
                        return Err(Self::Error::UnknownKey {
                            path,
                            key: unknown.clone(),
                        });
                    }
                    admitted.insert(
                        key.clone(),
                        SolidityVectorKindNamesDocument {
                            file: document_text_field(names, "file", format!("{path}.file"))?,
                            struct_name: document_text_field(
                                names,
                                "struct_name",
                                format!("{path}.struct_name"),
                            )?,
                            decode_function: document_text_field(
                                names,
                                "decode_function",
                                format!("{path}.decode_function"),
                            )?,
                            path_constant: document_text_field(
                                names,
                                "path_constant",
                                format!("{path}.path_constant"),
                            )?,
                        },
                    );
                }
                Some(admitted)
            }
            Some(_) => {
                return Err(Self::Error::NotATable {
                    path: "kinds".to_string(),
                });
            }
        };
        let constants_library =
            library_names_document(fields.get("constants_library"), "constants_library")?;
        let records_library =
            library_names_document(fields.get("records_library"), "records_library")?;
        let foundry_root =
            document_text_field(&fields, "foundry_root", "foundry_root".to_string())?;
        let generated_directory = match fields.get("generated_directory") {
            None => None,
            Some(serde_json::Value::Array(items)) => {
                let mut texts = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        serde_json::Value::String(text) => texts.push(text.clone()),
                        _ => {
                            return Err(Self::Error::NotTextList {
                                path: "generated_directory".to_string(),
                            });
                        }
                    }
                }
                Some(texts)
            }
            Some(_) => {
                return Err(Self::Error::NotTextList {
                    path: "generated_directory".to_string(),
                });
            }
        };
        let compiler_version =
            document_text_field(&fields, "compiler_version", "compiler_version".to_string())?;
        let license = document_text_field(&fields, "license", "license".to_string())?;
        Ok(SolidityGenerateSettingsDocument {
            kinds,
            constants_library,
            records_library,
            foundry_root,
            generated_directory,
            compiler_version,
            license,
        })
    }
}

fn resolve_setting<'a>(
    declaration: &'a GenerateDeclaration,
    setting: GenerateSettingIdentifier,
    supplied: Option<String>,
) -> Result<(String, &'a SettingStatement), AdmitSolidityGenerateSettingsErrorReturn> {
    let Some(statement) = declaration
        .settings
        .iter()
        .find(|statement| statement.setting == setting)
    else {
        return Err(AdmitSolidityGenerateSettingsErrorReturn::UndeclaredSetting { setting });
    };
    let text = match (statement.disposition, supplied) {
        (SettingDisposition::Fixed { .. }, Some(supplied)) => {
            return Err(AdmitSolidityGenerateSettingsErrorReturn::FixedSetting {
                setting,
                supplied,
            });
        }
        (SettingDisposition::Fixed { value }, None) => value.to_string(),
        (SettingDisposition::Settable { .. }, Some(supplied)) => supplied,
        (SettingDisposition::Settable { default, .. }, None) => default.to_string(),
    };
    Ok((text, statement))
}

fn vector_kind_setting_identifiers(kind: VectorKind) -> [GenerateSettingIdentifier; 4] {
    match kind {
        VectorKind::G1Addition => [
            GenerateSettingIdentifier::G1AdditionFile,
            GenerateSettingIdentifier::G1AdditionStructName,
            GenerateSettingIdentifier::G1AdditionDecodeFunction,
            GenerateSettingIdentifier::G1AdditionPathConstant,
        ],
        VectorKind::G1Multiplication => [
            GenerateSettingIdentifier::G1MultiplicationFile,
            GenerateSettingIdentifier::G1MultiplicationStructName,
            GenerateSettingIdentifier::G1MultiplicationDecodeFunction,
            GenerateSettingIdentifier::G1MultiplicationPathConstant,
        ],
        VectorKind::PairingCheck => [
            GenerateSettingIdentifier::PairingCheckFile,
            GenerateSettingIdentifier::PairingCheckStructName,
            GenerateSettingIdentifier::PairingCheckDecodeFunction,
            GenerateSettingIdentifier::PairingCheckPathConstant,
        ],
        VectorKind::G2Addition => [
            GenerateSettingIdentifier::G2AdditionFile,
            GenerateSettingIdentifier::G2AdditionStructName,
            GenerateSettingIdentifier::G2AdditionDecodeFunction,
            GenerateSettingIdentifier::G2AdditionPathConstant,
        ],
        VectorKind::G1MultiScalarMultiplication => [
            GenerateSettingIdentifier::G1MultiScalarMultiplicationFile,
            GenerateSettingIdentifier::G1MultiScalarMultiplicationStructName,
            GenerateSettingIdentifier::G1MultiScalarMultiplicationDecodeFunction,
            GenerateSettingIdentifier::G1MultiScalarMultiplicationPathConstant,
        ],
        VectorKind::G2MultiScalarMultiplication => [
            GenerateSettingIdentifier::G2MultiScalarMultiplicationFile,
            GenerateSettingIdentifier::G2MultiScalarMultiplicationStructName,
            GenerateSettingIdentifier::G2MultiScalarMultiplicationDecodeFunction,
            GenerateSettingIdentifier::G2MultiScalarMultiplicationPathConstant,
        ],
        VectorKind::DecodeRejection => [
            GenerateSettingIdentifier::DecodeRejectionFile,
            GenerateSettingIdentifier::DecodeRejectionStructName,
            GenerateSettingIdentifier::DecodeRejectionDecodeFunction,
            GenerateSettingIdentifier::DecodeRejectionPathConstant,
        ],
        VectorKind::HashToScalar => [
            GenerateSettingIdentifier::HashToScalarFile,
            GenerateSettingIdentifier::HashToScalarStructName,
            GenerateSettingIdentifier::HashToScalarDecodeFunction,
            GenerateSettingIdentifier::HashToScalarPathConstant,
        ],
        VectorKind::IdentityMapping => [
            GenerateSettingIdentifier::IdentityMappingFile,
            GenerateSettingIdentifier::IdentityMappingStructName,
            GenerateSettingIdentifier::IdentityMappingDecodeFunction,
            GenerateSettingIdentifier::IdentityMappingPathConstant,
        ],
        VectorKind::Possession => [
            GenerateSettingIdentifier::PossessionFile,
            GenerateSettingIdentifier::PossessionStructName,
            GenerateSettingIdentifier::PossessionDecodeFunction,
            GenerateSettingIdentifier::PossessionPathConstant,
        ],
        VectorKind::Challenge => [
            GenerateSettingIdentifier::ChallengeFile,
            GenerateSettingIdentifier::ChallengeStructName,
            GenerateSettingIdentifier::ChallengeDecodeFunction,
            GenerateSettingIdentifier::ChallengePathConstant,
        ],
        VectorKind::MintProof => [
            GenerateSettingIdentifier::MintProofFile,
            GenerateSettingIdentifier::MintProofStructName,
            GenerateSettingIdentifier::MintProofDecodeFunction,
            GenerateSettingIdentifier::MintProofPathConstant,
        ],
        VectorKind::TransferProof => [
            GenerateSettingIdentifier::TransferProofFile,
            GenerateSettingIdentifier::TransferProofStructName,
            GenerateSettingIdentifier::TransferProofDecodeFunction,
            GenerateSettingIdentifier::TransferProofPathConstant,
        ],
        VectorKind::CellValues => [
            GenerateSettingIdentifier::CellValuesFile,
            GenerateSettingIdentifier::CellValuesStructName,
            GenerateSettingIdentifier::CellValuesDecodeFunction,
            GenerateSettingIdentifier::CellValuesPathConstant,
        ],
    }
}

fn admit_vector_kind_names(
    declaration: &GenerateDeclaration,
    kind: VectorKind,
    document: Option<&SolidityVectorKindNamesDocument>,
) -> Result<SolidityVectorKindNames, AdmitSolidityGenerateSettingsErrorReturn> {
    let [file_setting, struct_setting, decode_setting, path_setting] =
        vector_kind_setting_identifiers(kind);
    let file_name = GeneratedFileName::try_new(GeneratedFileNameConstructorParams {
        text: resolve_setting(
            declaration,
            file_setting,
            document.and_then(|names| names.file.clone()),
        )?
        .0,
    })
    .map_err(|error| AdmitSolidityGenerateSettingsErrorReturn::FileName {
        setting: file_setting,
        error,
    })?;
    let struct_name = SolidityTypeName::try_new(SolidityTypeNameConstructorParams {
        text: resolve_setting(
            declaration,
            struct_setting,
            document.and_then(|names| names.struct_name.clone()),
        )?
        .0,
    })
    .map_err(|error| AdmitSolidityGenerateSettingsErrorReturn::TypeName {
        setting: struct_setting,
        error,
    })?;
    let decode_function_name = SolidityMemberName::try_new(SolidityMemberNameConstructorParams {
        text: resolve_setting(
            declaration,
            decode_setting,
            document.and_then(|names| names.decode_function.clone()),
        )?
        .0,
    })
    .map_err(
        |error| AdmitSolidityGenerateSettingsErrorReturn::MemberName {
            setting: decode_setting,
            error,
        },
    )?;
    let path_constant_name = SolidityConstantName::try_new(SolidityConstantNameConstructorParams {
        text: resolve_setting(
            declaration,
            path_setting,
            document.and_then(|names| names.path_constant.clone()),
        )?
        .0,
    })
    .map_err(
        |error| AdmitSolidityGenerateSettingsErrorReturn::ConstantName {
            setting: path_setting,
            error,
        },
    )?;
    Ok(SolidityVectorKindNames {
        file_name,
        struct_name,
        decode_function_name,
        path_constant_name,
    })
}

fn admit_library_names(
    declaration: &GenerateDeclaration,
    file_setting: GenerateSettingIdentifier,
    library_setting: GenerateSettingIdentifier,
    document: Option<&SolidityLibraryNamesDocument>,
) -> Result<SolidityLibraryNames, AdmitSolidityGenerateSettingsErrorReturn> {
    let file_name = GeneratedFileName::try_new(GeneratedFileNameConstructorParams {
        text: resolve_setting(
            declaration,
            file_setting,
            document.and_then(|names| names.file.clone()),
        )?
        .0,
    })
    .map_err(|error| AdmitSolidityGenerateSettingsErrorReturn::FileName {
        setting: file_setting,
        error,
    })?;
    let library_name = SolidityLibraryName::try_new(SolidityLibraryNameConstructorParams {
        text: resolve_setting(
            declaration,
            library_setting,
            document.and_then(|names| names.library.clone()),
        )?
        .0,
    })
    .map_err(
        |error| AdmitSolidityGenerateSettingsErrorReturn::LibraryName {
            setting: library_setting,
            error,
        },
    )?;
    Ok(SolidityLibraryNames {
        file_name,
        library_name,
    })
}

fn version_is_less(version: &SettingVersion, bound: &SettingVersion) -> bool {
    (version.major, version.minor, version.patch) < (bound.major, bound.minor, bound.patch)
}

fn admit_compiler_version(
    statement: &SettingStatement,
    text: String,
) -> Result<SolidityCompilerVersion, AdmitSolidityGenerateSettingsErrorReturn> {
    const SETTING: GenerateSettingIdentifier = GenerateSettingIdentifier::CompilerVersion;
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 3 {
        return Err(
            AdmitSolidityGenerateSettingsErrorReturn::CompilerVersionParts {
                setting: SETTING,
                text,
            },
        );
    }
    let mut version = [0_u16; 3];
    for (index, part) in parts.iter().enumerate() {
        version[index] = u16::from_str(part).map_err(|_| {
            AdmitSolidityGenerateSettingsErrorReturn::CompilerVersionPart {
                setting: SETTING,
                index,
                text: (*part).to_string(),
            }
        })?;
    }
    if let SettingDisposition::Settable { bounds, .. } = statement.disposition {
        match bounds {
            SettingBounds::Unbounded => {}
            SettingBounds::VersionWithin { at_least, below } => {
                let supplied = SettingVersion {
                    major: version[0],
                    minor: version[1],
                    patch: version[2],
                };
                if version_is_less(&supplied, &at_least) || !version_is_less(&supplied, &below) {
                    return Err(AdmitSolidityGenerateSettingsErrorReturn::OutOfBounds {
                        setting: SETTING,
                        supplied: text,
                    });
                }
            }
        }
    }
    Ok(SolidityCompilerVersion {
        major: version[0],
        minor: version[1],
        patch: version[2],
    })
}

pub fn admit_solidity_generate_settings<'a>(
    deps: &AdmitSolidityGenerateSettingsDeps<'a>,
    _params: AdmitSolidityGenerateSettingsParams,
    payload: AdmitSolidityGenerateSettingsPayload,
) -> AdmitSolidityGenerateSettingsReturn {
    let document = payload.document;

    if let Some(kinds) = &document.kinds {
        if let Some(text) = kinds.keys().find(|key| {
            VectorKind::try_new(VectorKindConstructorParams {
                text: (*key).clone(),
            })
            .is_err()
        }) {
            return Err(AdmitSolidityGenerateSettingsErrorReturn::UnknownKind {
                text: text.clone(),
            });
        }
    }

    let mut kinds = Vec::with_capacity(deps.declaration.kinds.len());
    for declaration in deps.declaration.kinds {
        let supplied = document
            .kinds
            .as_ref()
            .and_then(|kinds| kinds.get(declaration.kind.name()));
        kinds.push(SolidityVectorKindSettings {
            kind: declaration.kind,
            names: admit_vector_kind_names(deps.declaration, declaration.kind, supplied)?,
        });
    }

    let constants_library = admit_library_names(
        deps.declaration,
        GenerateSettingIdentifier::ConstantsLibraryFile,
        GenerateSettingIdentifier::ConstantsLibraryLibrary,
        document.constants_library.as_ref(),
    )?;
    let records_library = admit_library_names(
        deps.declaration,
        GenerateSettingIdentifier::RecordsLibraryFile,
        GenerateSettingIdentifier::RecordsLibraryLibrary,
        document.records_library.as_ref(),
    )?;

    let foundry_root = PathBuf::from(
        resolve_setting(
            deps.declaration,
            GenerateSettingIdentifier::FoundryRoot,
            document.foundry_root.clone(),
        )?
        .0,
    );

    let default_directory = resolve_setting(
        deps.declaration,
        GenerateSettingIdentifier::GeneratedDirectory,
        None,
    )?
    .0;
    let segment_texts: Vec<String> = match &document.generated_directory {
        Some(texts) => texts.clone(),
        None => default_directory.split('/').map(String::from).collect(),
    };
    let mut segments = Vec::with_capacity(segment_texts.len());
    for (index, text) in segment_texts.into_iter().enumerate() {
        segments.push(
            GeneratedFileName::try_new(GeneratedFileNameConstructorParams { text }).map_err(
                |error| AdmitSolidityGenerateSettingsErrorReturn::DirectorySegment { index, error },
            )?,
        );
    }
    let generated_directory =
        GeneratedDirectory::try_new(GeneratedDirectoryConstructorParams { segments })
            .map_err(|error| AdmitSolidityGenerateSettingsErrorReturn::Directory { error })?;

    let (version_text, version_statement) = resolve_setting(
        deps.declaration,
        GenerateSettingIdentifier::CompilerVersion,
        document.compiler_version.clone(),
    )?;
    let compiler_version = admit_compiler_version(version_statement, version_text)?;

    let license = SpdxLicenseIdentifier::try_new(SpdxLicenseIdentifierConstructorParams {
        text: resolve_setting(
            deps.declaration,
            GenerateSettingIdentifier::License,
            document.license.clone(),
        )?
        .0,
    })
    .map_err(|error| AdmitSolidityGenerateSettingsErrorReturn::License { error })?;

    Ok(AdmitSolidityGenerateSettingsSuccessReturn {
        settings: SolidityGenerateSettings {
            kinds,
            constants_library,
            records_library,
            foundry_root,
            generated_directory,
            compiler_version,
            license,
        },
    })
}
