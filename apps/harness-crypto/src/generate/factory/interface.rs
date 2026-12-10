use chain_forms::{
    ChainFormsConcrete, ChainFormsIdentifier, IChainForms, LookupChainFormsDeclarationFn,
};
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{ChainFormsDeclaration, CreateChainFormsErrorReturn};
use core::convert::Infallible;
use core::num::NonZeroU32;
#[cfg(any(test, feature = "mocks"))]
use encoding::{
    CreateEncodingErrorReturn, CreateEncodingParams, EncodingDeclaration, IDecoderAdapter,
};
use encoding::{
    EncodingConcrete, EncodingIdentifier, IEncoderAdapter, LookupEncodingDeclarationFn,
};
#[cfg(any(test, feature = "mocks"))]
use envelope::{CreateKeyAgreementErrorReturn, CreateKeyAgreementParams, KeyAgreementDeclaration};
use envelope::{IKeyAgreementAdapter, KeyAgreementConcrete, LookupEnvelopeDeclarationFn};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
#[cfg(any(test, feature = "mocks"))]
use hashing::Root;
#[cfg(any(test, feature = "mocks"))]
use kem::{CreateKemErrorReturn, CreateKemParams, KemDeclaration};
use kem::{ICredentialKemAdapter, KemConcrete, LookupKemDeclarationFn};
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams, PairingDeclaration};
use pairing::{IPairingArithmetic, IPairingReference, LookupPairingDeclarationFn, PairingConcrete};
#[cfg(any(test, feature = "mocks"))]
use proof::{CreateDeliveryProofErrorReturn, CreateDeliveryProofParams, DeliveryProofDeclaration};
use proof::{
    DeliveryContext, DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    IDeliveryProofAdapter, LookupProofDeclarationFn, MintPurpose, TransferPurpose,
};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};
use std::path::PathBuf;

use super::super::admit_generate_composition::provides::{
    AdmitGenerateCompositionDeps, AdmitGenerateCompositionErrorReturn, AdmitGenerateCompositionFn,
};
use super::super::lookup_generate_declaration::provides::LookupGenerateDeclarationFn;
use super::super::solidity::provides::{SolidityGenerateErrorReturn, SolidityGenerateSettings};
use crate::delivery::provides::AdmittedKemIdentity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorCount {
    pub(super) count: NonZeroU32,
}

pub struct VectorCountConstructorParams {
    pub count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorCountTryNewErrorReturn {
    Zero,
}

pub type VectorCountTryNewReturn = Result<VectorCount, VectorCountTryNewErrorReturn>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsmTermCount {
    pub(super) count: NonZeroU32,
}

pub struct MsmTermCountConstructorParams {
    pub count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsmTermCountTryNewErrorReturn {
    Zero,
}

pub type MsmTermCountTryNewReturn = Result<MsmTermCount, MsmTermCountTryNewErrorReturn>;

pub const GENERATE_INTERFACE_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ContractSuiteIdentifier {
    Evm,
}

impl ContractSuiteIdentifier {
    pub const fn name(self) -> &'static str {
        match self {
            ContractSuiteIdentifier::Evm => "evm",
        }
    }
}

pub const CONTRACT_SUITE_IDENTIFIERS: &[ContractSuiteIdentifier] = &[ContractSuiteIdentifier::Evm];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorKind {
    G1Addition,
    G1Multiplication,
    PairingCheck,
    G2Addition,
    G1MultiScalarMultiplication,
    G2MultiScalarMultiplication,
    DecodeRejection,
    HashToScalar,
    IdentityMapping,
    Possession,
    Challenge,
    MintProof,
    TransferProof,
    CellValues,
}

pub const VECTOR_KINDS: &[VectorKind] = &[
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

pub struct VectorKindConstructorParams {
    pub text: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VectorKindTryNewErrorReturn {
    Unknown { text: String },
}

pub type VectorKindTryNewReturn = Result<VectorKind, VectorKindTryNewErrorReturn>;

impl VectorKind {
    pub const fn name(&self) -> &'static str {
        match *self {
            VectorKind::G1Addition => "G1Addition",
            VectorKind::G1Multiplication => "G1Multiplication",
            VectorKind::PairingCheck => "PairingCheck",
            VectorKind::G2Addition => "G2Addition",
            VectorKind::G1MultiScalarMultiplication => "G1MultiScalarMultiplication",
            VectorKind::G2MultiScalarMultiplication => "G2MultiScalarMultiplication",
            VectorKind::DecodeRejection => "DecodeRejection",
            VectorKind::HashToScalar => "HashToScalar",
            VectorKind::IdentityMapping => "IdentityMapping",
            VectorKind::Possession => "Possession",
            VectorKind::Challenge => "Challenge",
            VectorKind::MintProof => "MintProof",
            VectorKind::TransferProof => "TransferProof",
            VectorKind::CellValues => "CellValues",
        }
    }

    pub fn try_new(params: VectorKindConstructorParams) -> VectorKindTryNewReturn {
        for member in VECTOR_KINDS {
            if member.name() == params.text {
                return Ok(*member);
            }
        }
        Err(VectorKindTryNewErrorReturn::Unknown { text: params.text })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorKindSizing {
    Drawn,
    DrawnTerms,
    DrawnMessages,
    Enumerated,
    OverConfiguredInputs,
}

pub const VECTOR_KIND_SIZINGS: &[VectorKindSizing] = &[
    VectorKindSizing::Drawn,
    VectorKindSizing::DrawnTerms,
    VectorKindSizing::DrawnMessages,
    VectorKindSizing::Enumerated,
    VectorKindSizing::OverConfiguredInputs,
];

impl VectorKindSizing {
    pub const fn name(&self) -> &'static str {
        match *self {
            VectorKindSizing::Drawn => "drawn",
            VectorKindSizing::DrawnTerms => "drawn_terms",
            VectorKindSizing::DrawnMessages => "drawn_messages",
            VectorKindSizing::Enumerated => "enumerated",
            VectorKindSizing::OverConfiguredInputs => "over_configured_inputs",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorKindDeclaration {
    pub kind: VectorKind,
    pub sizing: VectorKindSizing,
    pub requires_second_group_arithmetic: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingBounds {
    Unbounded,
    VersionWithin {
        at_least: SettingVersion,
        below: SettingVersion,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingDisposition {
    Fixed {
        value: &'static str,
    },
    Settable {
        bounds: SettingBounds,
        default: &'static str,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GenerateSettingIdentifier {
    CompilerVersion,
    License,
    FoundryRoot,
    GeneratedDirectory,
    ConstantsLibraryFile,
    ConstantsLibraryLibrary,
    RecordsLibraryFile,
    RecordsLibraryLibrary,
    G1AdditionFile,
    G1AdditionStructName,
    G1AdditionDecodeFunction,
    G1AdditionPathConstant,
    G1MultiplicationFile,
    G1MultiplicationStructName,
    G1MultiplicationDecodeFunction,
    G1MultiplicationPathConstant,
    PairingCheckFile,
    PairingCheckStructName,
    PairingCheckDecodeFunction,
    PairingCheckPathConstant,
    G2AdditionFile,
    G2AdditionStructName,
    G2AdditionDecodeFunction,
    G2AdditionPathConstant,
    G1MultiScalarMultiplicationFile,
    G1MultiScalarMultiplicationStructName,
    G1MultiScalarMultiplicationDecodeFunction,
    G1MultiScalarMultiplicationPathConstant,
    G2MultiScalarMultiplicationFile,
    G2MultiScalarMultiplicationStructName,
    G2MultiScalarMultiplicationDecodeFunction,
    G2MultiScalarMultiplicationPathConstant,
    DecodeRejectionFile,
    DecodeRejectionStructName,
    DecodeRejectionDecodeFunction,
    DecodeRejectionPathConstant,
    HashToScalarFile,
    HashToScalarStructName,
    HashToScalarDecodeFunction,
    HashToScalarPathConstant,
    IdentityMappingFile,
    IdentityMappingStructName,
    IdentityMappingDecodeFunction,
    IdentityMappingPathConstant,
    PossessionFile,
    PossessionStructName,
    PossessionDecodeFunction,
    PossessionPathConstant,
    ChallengeFile,
    ChallengeStructName,
    ChallengeDecodeFunction,
    ChallengePathConstant,
    MintProofFile,
    MintProofStructName,
    MintProofDecodeFunction,
    MintProofPathConstant,
    TransferProofFile,
    TransferProofStructName,
    TransferProofDecodeFunction,
    TransferProofPathConstant,
    CellValuesFile,
    CellValuesStructName,
    CellValuesDecodeFunction,
    CellValuesPathConstant,
}

impl GenerateSettingIdentifier {
    pub const fn name(&self) -> &'static str {
        match *self {
            GenerateSettingIdentifier::CompilerVersion => "compiler_version",
            GenerateSettingIdentifier::License => "license",
            GenerateSettingIdentifier::FoundryRoot => "foundry_root",
            GenerateSettingIdentifier::GeneratedDirectory => "generated_directory",
            GenerateSettingIdentifier::ConstantsLibraryFile => "constants_library.file",
            GenerateSettingIdentifier::ConstantsLibraryLibrary => "constants_library.library",
            GenerateSettingIdentifier::RecordsLibraryFile => "records_library.file",
            GenerateSettingIdentifier::RecordsLibraryLibrary => "records_library.library",
            GenerateSettingIdentifier::G1AdditionFile => "kinds.G1Addition.file",
            GenerateSettingIdentifier::G1AdditionStructName => "kinds.G1Addition.struct_name",
            GenerateSettingIdentifier::G1AdditionDecodeFunction => {
                "kinds.G1Addition.decode_function"
            }
            GenerateSettingIdentifier::G1AdditionPathConstant => "kinds.G1Addition.path_constant",
            GenerateSettingIdentifier::G1MultiplicationFile => "kinds.G1Multiplication.file",
            GenerateSettingIdentifier::G1MultiplicationStructName => {
                "kinds.G1Multiplication.struct_name"
            }
            GenerateSettingIdentifier::G1MultiplicationDecodeFunction => {
                "kinds.G1Multiplication.decode_function"
            }
            GenerateSettingIdentifier::G1MultiplicationPathConstant => {
                "kinds.G1Multiplication.path_constant"
            }
            GenerateSettingIdentifier::PairingCheckFile => "kinds.PairingCheck.file",
            GenerateSettingIdentifier::PairingCheckStructName => "kinds.PairingCheck.struct_name",
            GenerateSettingIdentifier::PairingCheckDecodeFunction => {
                "kinds.PairingCheck.decode_function"
            }
            GenerateSettingIdentifier::PairingCheckPathConstant => {
                "kinds.PairingCheck.path_constant"
            }
            GenerateSettingIdentifier::G2AdditionFile => "kinds.G2Addition.file",
            GenerateSettingIdentifier::G2AdditionStructName => "kinds.G2Addition.struct_name",
            GenerateSettingIdentifier::G2AdditionDecodeFunction => {
                "kinds.G2Addition.decode_function"
            }
            GenerateSettingIdentifier::G2AdditionPathConstant => "kinds.G2Addition.path_constant",
            GenerateSettingIdentifier::G1MultiScalarMultiplicationFile => {
                "kinds.G1MultiScalarMultiplication.file"
            }
            GenerateSettingIdentifier::G1MultiScalarMultiplicationStructName => {
                "kinds.G1MultiScalarMultiplication.struct_name"
            }
            GenerateSettingIdentifier::G1MultiScalarMultiplicationDecodeFunction => {
                "kinds.G1MultiScalarMultiplication.decode_function"
            }
            GenerateSettingIdentifier::G1MultiScalarMultiplicationPathConstant => {
                "kinds.G1MultiScalarMultiplication.path_constant"
            }
            GenerateSettingIdentifier::G2MultiScalarMultiplicationFile => {
                "kinds.G2MultiScalarMultiplication.file"
            }
            GenerateSettingIdentifier::G2MultiScalarMultiplicationStructName => {
                "kinds.G2MultiScalarMultiplication.struct_name"
            }
            GenerateSettingIdentifier::G2MultiScalarMultiplicationDecodeFunction => {
                "kinds.G2MultiScalarMultiplication.decode_function"
            }
            GenerateSettingIdentifier::G2MultiScalarMultiplicationPathConstant => {
                "kinds.G2MultiScalarMultiplication.path_constant"
            }
            GenerateSettingIdentifier::DecodeRejectionFile => "kinds.DecodeRejection.file",
            GenerateSettingIdentifier::DecodeRejectionStructName => {
                "kinds.DecodeRejection.struct_name"
            }
            GenerateSettingIdentifier::DecodeRejectionDecodeFunction => {
                "kinds.DecodeRejection.decode_function"
            }
            GenerateSettingIdentifier::DecodeRejectionPathConstant => {
                "kinds.DecodeRejection.path_constant"
            }
            GenerateSettingIdentifier::HashToScalarFile => "kinds.HashToScalar.file",
            GenerateSettingIdentifier::HashToScalarStructName => "kinds.HashToScalar.struct_name",
            GenerateSettingIdentifier::HashToScalarDecodeFunction => {
                "kinds.HashToScalar.decode_function"
            }
            GenerateSettingIdentifier::HashToScalarPathConstant => {
                "kinds.HashToScalar.path_constant"
            }
            GenerateSettingIdentifier::IdentityMappingFile => "kinds.IdentityMapping.file",
            GenerateSettingIdentifier::IdentityMappingStructName => {
                "kinds.IdentityMapping.struct_name"
            }
            GenerateSettingIdentifier::IdentityMappingDecodeFunction => {
                "kinds.IdentityMapping.decode_function"
            }
            GenerateSettingIdentifier::IdentityMappingPathConstant => {
                "kinds.IdentityMapping.path_constant"
            }
            GenerateSettingIdentifier::PossessionFile => "kinds.Possession.file",
            GenerateSettingIdentifier::PossessionStructName => "kinds.Possession.struct_name",
            GenerateSettingIdentifier::PossessionDecodeFunction => {
                "kinds.Possession.decode_function"
            }
            GenerateSettingIdentifier::PossessionPathConstant => "kinds.Possession.path_constant",
            GenerateSettingIdentifier::ChallengeFile => "kinds.Challenge.file",
            GenerateSettingIdentifier::ChallengeStructName => "kinds.Challenge.struct_name",
            GenerateSettingIdentifier::ChallengeDecodeFunction => "kinds.Challenge.decode_function",
            GenerateSettingIdentifier::ChallengePathConstant => "kinds.Challenge.path_constant",
            GenerateSettingIdentifier::MintProofFile => "kinds.MintProof.file",
            GenerateSettingIdentifier::MintProofStructName => "kinds.MintProof.struct_name",
            GenerateSettingIdentifier::MintProofDecodeFunction => "kinds.MintProof.decode_function",
            GenerateSettingIdentifier::MintProofPathConstant => "kinds.MintProof.path_constant",
            GenerateSettingIdentifier::TransferProofFile => "kinds.TransferProof.file",
            GenerateSettingIdentifier::TransferProofStructName => "kinds.TransferProof.struct_name",
            GenerateSettingIdentifier::TransferProofDecodeFunction => {
                "kinds.TransferProof.decode_function"
            }
            GenerateSettingIdentifier::TransferProofPathConstant => {
                "kinds.TransferProof.path_constant"
            }
            GenerateSettingIdentifier::CellValuesFile => "kinds.CellValues.file",
            GenerateSettingIdentifier::CellValuesStructName => "kinds.CellValues.struct_name",
            GenerateSettingIdentifier::CellValuesDecodeFunction => {
                "kinds.CellValues.decode_function"
            }
            GenerateSettingIdentifier::CellValuesPathConstant => "kinds.CellValues.path_constant",
        }
    }
}

pub const GENERATE_SETTING_IDENTIFIERS: &[GenerateSettingIdentifier] = &[
    GenerateSettingIdentifier::CompilerVersion,
    GenerateSettingIdentifier::License,
    GenerateSettingIdentifier::FoundryRoot,
    GenerateSettingIdentifier::GeneratedDirectory,
    GenerateSettingIdentifier::ConstantsLibraryFile,
    GenerateSettingIdentifier::ConstantsLibraryLibrary,
    GenerateSettingIdentifier::RecordsLibraryFile,
    GenerateSettingIdentifier::RecordsLibraryLibrary,
    GenerateSettingIdentifier::G1AdditionFile,
    GenerateSettingIdentifier::G1AdditionStructName,
    GenerateSettingIdentifier::G1AdditionDecodeFunction,
    GenerateSettingIdentifier::G1AdditionPathConstant,
    GenerateSettingIdentifier::G1MultiplicationFile,
    GenerateSettingIdentifier::G1MultiplicationStructName,
    GenerateSettingIdentifier::G1MultiplicationDecodeFunction,
    GenerateSettingIdentifier::G1MultiplicationPathConstant,
    GenerateSettingIdentifier::PairingCheckFile,
    GenerateSettingIdentifier::PairingCheckStructName,
    GenerateSettingIdentifier::PairingCheckDecodeFunction,
    GenerateSettingIdentifier::PairingCheckPathConstant,
    GenerateSettingIdentifier::G2AdditionFile,
    GenerateSettingIdentifier::G2AdditionStructName,
    GenerateSettingIdentifier::G2AdditionDecodeFunction,
    GenerateSettingIdentifier::G2AdditionPathConstant,
    GenerateSettingIdentifier::G1MultiScalarMultiplicationFile,
    GenerateSettingIdentifier::G1MultiScalarMultiplicationStructName,
    GenerateSettingIdentifier::G1MultiScalarMultiplicationDecodeFunction,
    GenerateSettingIdentifier::G1MultiScalarMultiplicationPathConstant,
    GenerateSettingIdentifier::G2MultiScalarMultiplicationFile,
    GenerateSettingIdentifier::G2MultiScalarMultiplicationStructName,
    GenerateSettingIdentifier::G2MultiScalarMultiplicationDecodeFunction,
    GenerateSettingIdentifier::G2MultiScalarMultiplicationPathConstant,
    GenerateSettingIdentifier::DecodeRejectionFile,
    GenerateSettingIdentifier::DecodeRejectionStructName,
    GenerateSettingIdentifier::DecodeRejectionDecodeFunction,
    GenerateSettingIdentifier::DecodeRejectionPathConstant,
    GenerateSettingIdentifier::HashToScalarFile,
    GenerateSettingIdentifier::HashToScalarStructName,
    GenerateSettingIdentifier::HashToScalarDecodeFunction,
    GenerateSettingIdentifier::HashToScalarPathConstant,
    GenerateSettingIdentifier::IdentityMappingFile,
    GenerateSettingIdentifier::IdentityMappingStructName,
    GenerateSettingIdentifier::IdentityMappingDecodeFunction,
    GenerateSettingIdentifier::IdentityMappingPathConstant,
    GenerateSettingIdentifier::PossessionFile,
    GenerateSettingIdentifier::PossessionStructName,
    GenerateSettingIdentifier::PossessionDecodeFunction,
    GenerateSettingIdentifier::PossessionPathConstant,
    GenerateSettingIdentifier::ChallengeFile,
    GenerateSettingIdentifier::ChallengeStructName,
    GenerateSettingIdentifier::ChallengeDecodeFunction,
    GenerateSettingIdentifier::ChallengePathConstant,
    GenerateSettingIdentifier::MintProofFile,
    GenerateSettingIdentifier::MintProofStructName,
    GenerateSettingIdentifier::MintProofDecodeFunction,
    GenerateSettingIdentifier::MintProofPathConstant,
    GenerateSettingIdentifier::TransferProofFile,
    GenerateSettingIdentifier::TransferProofStructName,
    GenerateSettingIdentifier::TransferProofDecodeFunction,
    GenerateSettingIdentifier::TransferProofPathConstant,
    GenerateSettingIdentifier::CellValuesFile,
    GenerateSettingIdentifier::CellValuesStructName,
    GenerateSettingIdentifier::CellValuesDecodeFunction,
    GenerateSettingIdentifier::CellValuesPathConstant,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingStatement {
    pub setting: GenerateSettingIdentifier,
    pub disposition: SettingDisposition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerateDeclaration {
    pub concrete: GenerateConcrete,
    pub kinds: &'static [VectorKindDeclaration],
    pub adapter_version: u32,
    pub interface_version: u32,
    pub encoding_identifier: EncodingIdentifier,
    pub chain_forms_identifier: ChainFormsIdentifier,
    pub contract_suite: ContractSuiteIdentifier,
    pub settings: &'static [SettingStatement],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorKindSize {
    Drawn {
        count: VectorCount,
    },
    DrawnTerms {
        count: VectorCount,
        terms: MsmTermCount,
    },
    DrawnMessages {
        count: VectorCount,
        message_length: usize,
    },
    Enumerated,
    OverConfiguredInputs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorKindSettings {
    pub kind: VectorKind,
    pub size: VectorKindSize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorKindQuantities {
    pub count: Option<VectorCount>,
    pub terms: Option<MsmTermCount>,
    pub message_length: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorKindQuantity {
    Count,
    Terms,
    MessageLength,
}

impl VectorKindQuantity {
    pub const fn name(&self) -> &'static str {
        match *self {
            VectorKindQuantity::Count => "count",
            VectorKindQuantity::Terms => "terms",
            VectorKindQuantity::MessageLength => "message_length",
        }
    }
}

pub const VECTOR_KIND_QUANTITIES: &[VectorKindQuantity] = &[
    VectorKindQuantity::Count,
    VectorKindQuantity::Terms,
    VectorKindQuantity::MessageLength,
];

pub struct EmitParams;

pub struct EmitPayload<'a, F: IChainForms> {
    pub mint: &'a DeliveryContext<F, MintPurpose>,
    pub transfer: &'a DeliveryContext<F, TransferPurpose>,
    pub identities: &'a [AdmittedKemIdentity<'a>],
    pub proof_identity: AdmittedKemIdentity<'a>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmitSuccessReturn {
    pub files: Vec<EmittedFile>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmittedPurpose {
    Mint(MintPurpose),
    Transfer(TransferPurpose),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmittedFile {
    pub kind: Option<VectorKind>,
    pub path: PathBuf,
    pub purposes: Vec<EmittedPurpose>,
}

#[derive(Debug)]
pub enum EmitErrorReturn {
    MissingKindSize {
        kind: VectorKind,
    },
    Solidity(SolidityGenerateErrorReturn),
    #[cfg(any(test, feature = "mocks"))]
    Mock(MockIGenerateAdapterEmitErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockIGenerateAdapterFailureMode {
    NoFailure,
    WriteRefused,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockIGenerateAdapterEmitErrorReturn {
    WriteRefused,
}

pub type EmitReturn = Result<EmitSuccessReturn, EmitErrorReturn>;

pub trait IGenerateAdapter {
    type Forms: IChainForms;

    fn emit(&self, params: EmitParams, payload: EmitPayload<'_, Self::Forms>) -> EmitReturn;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GenerateConcrete {
    Solidity,
    #[cfg(any(test, feature = "mocks"))]
    Mock,
}

pub struct GenerateConcreteConstructorParams {
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenerateConcreteTryNewErrorReturn {
    Unknown { text: String },
}

pub type GenerateConcreteTryNewReturn = Result<GenerateConcrete, GenerateConcreteTryNewErrorReturn>;

impl GenerateConcrete {
    pub const fn name(self) -> &'static str {
        match self {
            GenerateConcrete::Solidity => "solidity",
            #[cfg(any(test, feature = "mocks"))]
            GenerateConcrete::Mock => "mock",
        }
    }

    pub fn try_new(params: GenerateConcreteConstructorParams) -> GenerateConcreteTryNewReturn {
        for member in GENERATE_CONCRETES {
            if member.name() == params.text {
                return Ok(*member);
            }
        }
        #[cfg(any(test, feature = "mocks"))]
        if GenerateConcrete::Mock.name() == params.text {
            return Ok(GenerateConcrete::Mock);
        }
        Err(GenerateConcreteTryNewErrorReturn::Unknown { text: params.text })
    }
}

pub const GENERATE_CONCRETES: &[GenerateConcrete] = &[GenerateConcrete::Solidity];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenerateSelection {
    Solidity {
        settings: Box<SolidityGenerateSettings>,
    },
    #[cfg(any(test, feature = "mocks"))]
    Mock(MockIGenerateAdapterFailureMode),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorKindConfiguration {
    pub kind: VectorKind,
    pub quantities: VectorKindQuantities,
}

pub trait IGenerateConsumer<F: IChainForms> {
    type Output;

    fn consume_generate<G: IGenerateAdapter<Forms = F>>(
        &self,
        params: ConsumeGenerateParams,
        payload: ConsumeGeneratePayload<G>,
    ) -> Self::Output;
}

pub struct ConsumeGenerateParams;

pub struct ConsumeGeneratePayload<G: IGenerateAdapter> {
    pub adapter: G,
    pub declaration: GenerateDeclaration,
}

pub struct CreateGenerateDeps<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    C,
> {
    pub pairing: &'a P,
    pub pairing_concrete: PairingConcrete,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub encoding_concrete: EncodingConcrete,
    pub random: &'a dyn IRandomSourceAdapter,
    pub kem: &'a K,
    pub kem_concrete: KemConcrete,
    pub key_agreement: &'a A,
    pub key_agreement_concrete: KeyAgreementConcrete,
    pub delivery_proof: &'a D,
    pub delivery_proof_concrete: DeliveryProofConcrete,
    pub chain_forms_concrete: ChainFormsConcrete,
    pub lookup_generate_declaration: LookupGenerateDeclarationFn,
    pub lookup_pairing_declaration: LookupPairingDeclarationFn,
    pub lookup_encoding_declaration: LookupEncodingDeclarationFn,
    pub lookup_chain_forms_declaration: LookupChainFormsDeclarationFn,
    pub lookup_kem_declaration: LookupKemDeclarationFn,
    pub lookup_envelope_declaration: LookupEnvelopeDeclarationFn,
    pub lookup_proof_declaration: LookupProofDeclarationFn,
    pub admit_generate_composition: AdmitGenerateCompositionFn,
    pub admit_generate_composition_deps: AdmitGenerateCompositionDeps,
    pub consumer: C,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateGenerateParams {
    pub concrete: GenerateSelection,
    pub kinds: Vec<VectorKindConfiguration>,
    pub statement_version: DeliveryStatementVersionIdentifier,
}

pub struct CreateGeneratePayload;

pub struct CreateGenerateSuccessReturn<O> {
    pub output: O,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateGenerateErrorReturn {
    UndeclaredKind {
        kind: VectorKind,
    },
    DuplicateKind {
        kind: VectorKind,
    },
    MissingQuantity {
        kind: VectorKind,
        quantity: VectorKindQuantity,
    },
    UnexpectedQuantity {
        kind: VectorKind,
        quantity: VectorKindQuantity,
    },
    MissingKind {
        kind: VectorKind,
    },
    Composition(AdmitGenerateCompositionErrorReturn),
    Solidity(Infallible),
}

pub type CreateGenerateReturn<O> =
    Result<CreateGenerateSuccessReturn<O>, CreateGenerateErrorReturn>;

pub type CreateGenerateFn<'a, P, E, K, A, D, C> = fn(
    &CreateGenerateDeps<'a, P, E, K, A, D, C>,
    CreateGenerateParams,
    CreateGeneratePayload,
) -> CreateGenerateReturn<
    <C as IGenerateConsumer<<D as IDeliveryProofAdapter>::Forms>>::Output,
>;

pub struct CreateGenerateAdapterPayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    C: IGenerateConsumer<D::Forms>,
> {
    pub pairing: &'a P,
    pub pairing_concrete: PairingConcrete,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub encoding_concrete: EncodingConcrete,
    pub random: &'a R,
    pub kem: &'a K,
    pub kem_concrete: KemConcrete,
    pub key_agreement: &'a A,
    pub key_agreement_concrete: KeyAgreementConcrete,
    pub delivery_proof: &'a D,
    pub delivery_proof_concrete: DeliveryProofConcrete,
    pub chain_forms_concrete: ChainFormsConcrete,
    pub consumer: C,
}

pub trait ICreateGenerateAdapter {
    fn create_generate_adapter<P, H, E, R, K, A, D, C>(
        &self,
        params: CreateGenerateParams,
        payload: CreateGenerateAdapterPayload<'_, P, H, E, R, K, A, D, C>,
    ) -> CreateGenerateReturn<C::Output>
    where
        P: IPairingArithmetic + IPairingReference,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter,
        R: IRandomSourceAdapter,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P>,
        C: IGenerateConsumer<D::Forms>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateGenerateAdapter;

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockICreateGenerateAdapterFailureMode {
    NoFailure,
    MissingKind,
}

#[cfg(any(test, feature = "mocks"))]
pub trait ICreateGenerateCaseConsumer {
    type Output;

    fn consume_create_generate_case<P, E, F, K, A, D>(
        &self,
        params: ConsumeCreateGenerateCaseParams,
        payload: ConsumeCreateGenerateCasePayload<'_, P, E, K, A, D>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        E: IEncoderAdapter + IDecoderAdapter,
        F: IChainForms,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P, Forms = F>;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeCreateGenerateCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeCreateGenerateCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub random: &'a dyn IRandomSourceAdapter,
    pub identities: Vec<AdmittedKemIdentity<'a>>,
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub kem_declaration: KemDeclaration,
    pub key_agreement_declaration: KeyAgreementDeclaration,
    pub proof_declaration: DeliveryProofDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateGenerateCaseDeps<C: ICreateGenerateCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateGenerateChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateGenerateCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: CreateGenerateChainFormsCaseParams,
    pub kem: CreateKemParams,
    pub key_agreement: CreateKeyAgreementParams,
    pub delivery_proof: CreateDeliveryProofParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateGenerateCasePayload<'a> {
    pub canonicals: &'a [&'a [u8]],
    pub roots: &'a [&'a Root],
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateGenerateCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum CreateGenerateCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Kem(CreateKemErrorReturn),
    KeyAgreement(CreateKeyAgreementErrorReturn),
    DeliveryProof(CreateDeliveryProofErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type CreateGenerateCaseReturn<O> =
    Result<CreateGenerateCaseSuccessReturn<O>, CreateGenerateCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunCreateGenerateCaseFn<C> =
    fn(
        &CreateGenerateCaseDeps<C>,
        CreateGenerateCaseParams,
        CreateGenerateCasePayload<'_>,
    ) -> CreateGenerateCaseReturn<<C as ICreateGenerateCaseConsumer>::Output>;
