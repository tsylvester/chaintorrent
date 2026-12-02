use chain_forms::ChainFormsDeclaration;
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{
    ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn, IChainForms,
};
use core::convert::Infallible;
use encoding::{CanonicalFieldKind, CanonicalFieldReaderErrorReturn, IEncoderAdapter};
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter};
use envelope::KeyAgreementDeclaration;
use kem::KemDeclaration;
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams, IPairingArithmetic};
use pairing::{IPairingReference, PairingDeclaration};
use proof::{DeliveryProofDeclaration, DeliveryStatementVersionIdentifier};

use super::super::render::provides::{
    SolidityConstantNameTryNewErrorReturn, SolidityLibraryEntry, SolidityMemberName,
    SolidityMemberNameTryNewErrorReturn, SolidityStringLiteralTryNewErrorReturn,
};

pub struct ConstantsDeps<'a, P: IPairingReference, E: IEncoderAdapter> {
    pub pairing: &'a P,
    pub encoder: &'a E,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConstantsParams {
    pub statement_version: DeliveryStatementVersionIdentifier,
}

pub struct ConstantsPayload<'a> {
    pub kem: &'a KemDeclaration,
    pub key_agreement: &'a KeyAgreementDeclaration,
    pub delivery_proof: &'a DeliveryProofDeclaration,
    pub pairing_declaration: &'a PairingDeclaration,
    pub chain_forms_declaration: &'a ChainFormsDeclaration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellValues {
    pub curve_name: String,
    pub precompile_encoding: String,
    pub scalar_field_order: [u8; 32],
    pub g1_generator: Vec<u8>,
    pub g2_generator: Vec<u8>,
    pub second_group_arithmetic: bool,
}

pub const CELL_VALUES_FIELD_COUNT: usize = 6;

pub const CELL_VALUES_MEMBER_NAMES: [&str; CELL_VALUES_FIELD_COUNT] = [
    "curveName",
    "precompileEncoding",
    "scalarFieldOrder",
    "g1Generator",
    "g2Generator",
    "secondGroupArithmetic",
];

pub const CELL_VALUES_FIELD_KINDS: [CanonicalFieldKind; CELL_VALUES_FIELD_COUNT] = [
    CanonicalFieldKind::Text,
    CanonicalFieldKind::Text,
    CanonicalFieldKind::FixedBytes32,
    CanonicalFieldKind::Bytes,
    CanonicalFieldKind::Bytes,
    CanonicalFieldKind::Unsigned16,
];

pub struct CellValuesDescription;

pub struct CellValuesDescriptionConstructorParams;

pub type CellValuesDescriptionTryNewReturn = Result<CellValuesDescription, Infallible>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellValuesFromFieldsErrorReturn {
    Fields(CanonicalFieldReaderErrorReturn),
    SecondGroupArithmetic { actual: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellValuesMemberNamesErrorReturn {
    MemberName(SolidityMemberNameTryNewErrorReturn),
}

pub type CellValuesMemberNamesReturn =
    Result<Vec<SolidityMemberName>, CellValuesMemberNamesErrorReturn>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstantsSuccessReturn {
    pub entries: Vec<SolidityLibraryEntry>,
    pub cell_values: CellValues,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstantsErrorReturn {
    ScalarFieldOrderLength { actual: usize },
    ConstantName(SolidityConstantNameTryNewErrorReturn),
    StringLiteral(SolidityStringLiteralTryNewErrorReturn),
}

pub type ConstantsReturn = Result<ConstantsSuccessReturn, ConstantsErrorReturn>;

pub type ConstantsFn<'a, P, E> =
    fn(&ConstantsDeps<'a, P, E>, ConstantsParams, ConstantsPayload<'_>) -> ConstantsReturn;

#[cfg(any(test, feature = "mocks"))]
pub trait IConstantsCaseConsumer {
    type Output;

    fn consume_constants_case<
        P: IPairingArithmetic + IPairingReference,
        E: IEncoderAdapter + IDecoderAdapter,
        F: IChainForms,
    >(
        &self,
        params: ConsumeConstantsCaseParams,
        payload: ConsumeConstantsCasePayload<'_, P, E, F>,
    ) -> Self::Output;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeConstantsCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeConstantsCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
> {
    pub pairing: &'a P,
    pub encoder: &'a E,
    pub forms: &'a F,
    pub pairing_declaration: &'a PairingDeclaration,
    pub chain_forms_declaration: &'a ChainFormsDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConstantsCaseDeps<C: IConstantsCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConstantsCaseParams {
    pub pairing: CreatePairingParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: ConstantsChainFormsCaseParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConstantsChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConstantsCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct ConstantsCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum ConstantsCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type ConstantsCaseReturn<O> = Result<ConstantsCaseSuccessReturn<O>, ConstantsCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunConstantsCaseFn<C: IConstantsCaseConsumer> =
    fn(
        &ConstantsCaseDeps<C>,
        ConstantsCaseParams,
        ConstantsCasePayload,
    ) -> ConstantsCaseReturn<<C as IConstantsCaseConsumer>::Output>;
