#![cfg(any(test, feature = "mocks"))]
#![allow(dead_code, clippy::too_many_arguments)]

use chain_forms::{
    AdmitChainFormsCompositionDepsOverrides, AdmitChainFormsCompositionParamsOverrides,
    ChainFormsConcrete, ChainFormsDeclaration, ChainFormsIdentifier, ConsumeChainFormsParams,
    ConsumeChainFormsPayload, CreateChainFormsDepsOverrides, CreateChainFormsErrorReturn,
    CreateChainFormsParamsOverrides, IChainForms, IChainFormsConsumer,
    LookupChainFormsDeclarationParamsOverrides, admit_chain_forms_composition,
    build_admit_chain_forms_composition_deps, build_admit_chain_forms_composition_params,
    build_admit_chain_forms_composition_payload, build_create_chain_forms_deps,
    build_create_chain_forms_params, build_create_chain_forms_payload,
    build_lookup_chain_forms_declaration_deps, build_lookup_chain_forms_declaration_params,
    build_lookup_chain_forms_declaration_payload, create_chain_forms,
    lookup_chain_forms_declaration,
};
use encoding::{
    ConsumeEncodingParams, ConsumeEncodingPayload, CreateEncodingDepsOverrides,
    CreateEncodingParams, CreateEncodingParamsOverrides, EncodingConcrete, IDecoderAdapter,
    IEncoderAdapter, IEncodingConsumer, LookupEncodingDeclarationParamsOverrides,
    build_create_encoding_deps, build_create_encoding_params, build_create_encoding_payload,
    build_lookup_encoding_declaration_deps, build_lookup_encoding_declaration_params,
    build_lookup_encoding_declaration_payload, create_encoding, lookup_encoding_declaration,
};
use envelope::KeyAgreementDeclaration;
use kem::KemDeclaration;
use pairing::{
    AdmitPairingCompositionDepsOverrides, AdmitPairingCompositionParamsOverrides,
    ConsumePairingParams, ConsumePairingPayload, CreatePairingErrorReturn, CreatePairingParams,
    CreatePairingPayload, IPairingArithmetic, IPairingConsumer, IPairingReference,
    LookupPairingDeclarationParamsOverrides, PairingDeclaration, admit_pairing_composition,
    build_admit_pairing_composition_deps, build_admit_pairing_composition_params,
    build_admit_pairing_composition_payload, build_create_pairing_deps,
    build_create_pairing_params, build_lookup_pairing_declaration_deps,
    build_lookup_pairing_declaration_params, build_lookup_pairing_declaration_payload,
    create_pairing, lookup_pairing_declaration,
};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofDeclaration, DeliveryStatementVersionIdentifier,
};

use super::super::render::provides::{SolidityLibraryEntry, build_solidity_library_entry};
use super::interface::{
    CellValues, CellValuesDescription, CellValuesDescriptionConstructorParams, ConstantsCaseDeps,
    ConstantsCaseErrorReturn, ConstantsCaseParams, ConstantsCasePayload, ConstantsCaseReturn,
    ConstantsCaseSuccessReturn, ConstantsChainFormsCaseParams, ConstantsDeps, ConstantsParams,
    ConstantsPayload, ConstantsReturn, ConstantsSuccessReturn, ConsumeConstantsCaseParams,
    ConsumeConstantsCasePayload, IConstantsCaseConsumer,
};

#[derive(Default)]
pub struct ConstantsDepsOverrides;

pub fn build_constants_deps<'a, P: IPairingReference, E: IEncoderAdapter>(
    pairing: &'a P,
    encoder: &'a E,
    _overrides: ConstantsDepsOverrides,
) -> ConstantsDeps<'a, P, E> {
    ConstantsDeps { pairing, encoder }
}

#[derive(Default)]
pub struct ConstantsParamsOverrides {
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
}

pub fn build_constants_params(overrides: ConstantsParamsOverrides) -> ConstantsParams {
    ConstantsParams {
        statement_version: overrides
            .statement_version
            .unwrap_or(DELIVERY_STATEMENT_VERSION_ONE),
    }
}

#[derive(Default)]
pub struct ConstantsPayloadOverrides;

pub fn build_constants_payload<'a>(
    kem: &'a KemDeclaration,
    key_agreement: &'a KeyAgreementDeclaration,
    delivery_proof: &'a DeliveryProofDeclaration,
    pairing_declaration: &'a PairingDeclaration,
    chain_forms_declaration: &'a ChainFormsDeclaration,
    _overrides: ConstantsPayloadOverrides,
) -> ConstantsPayload<'a> {
    ConstantsPayload {
        kem,
        key_agreement,
        delivery_proof,
        pairing_declaration,
        chain_forms_declaration,
    }
}

#[derive(Default)]
pub struct ConstantsSuccessReturnOverrides {
    pub entries: Option<Vec<SolidityLibraryEntry>>,
    pub cell_values: Option<CellValues>,
}

pub fn build_constants_success_return(
    overrides: ConstantsSuccessReturnOverrides,
) -> ConstantsSuccessReturn {
    ConstantsSuccessReturn {
        entries: overrides
            .entries
            .unwrap_or_else(|| vec![build_solidity_library_entry(Default::default())]),
        cell_values: overrides
            .cell_values
            .unwrap_or_else(|| build_cell_values(Default::default())),
    }
}

#[derive(Default)]
pub struct CellValuesOverrides {
    pub curve_name: Option<String>,
    pub precompile_encoding: Option<String>,
    pub scalar_field_order: Option<[u8; 32]>,
    pub g1_generator: Option<Vec<u8>>,
    pub g2_generator: Option<Vec<u8>>,
    pub second_group_arithmetic: Option<bool>,
}

pub fn build_cell_values(overrides: CellValuesOverrides) -> CellValues {
    CellValues {
        curve_name: overrides.curve_name.unwrap_or_else(|| "bn254".to_string()),
        precompile_encoding: overrides
            .precompile_encoding
            .unwrap_or_else(|| "eip196_eip197".to_string()),
        scalar_field_order: overrides.scalar_field_order.unwrap_or_else(|| {
            let mut bytes = [0x00; 32];
            bytes[30] = 0xFF;
            bytes[31] = 0xF1;
            bytes
        }),
        g1_generator: overrides
            .g1_generator
            .unwrap_or_else(|| 1u64.to_be_bytes().to_vec()),
        g2_generator: overrides
            .g2_generator
            .unwrap_or_else(|| 2u64.to_be_bytes().to_vec()),
        second_group_arithmetic: overrides.second_group_arithmetic.unwrap_or(false),
    }
}

#[derive(Default)]
pub struct CellValuesDescriptionConstructorParamsOverrides;

pub fn build_cell_values_description(
    _overrides: CellValuesDescriptionConstructorParamsOverrides,
) -> CellValuesDescription {
    let Ok(description) = CellValuesDescription::try_new(CellValuesDescriptionConstructorParams);
    description
}

pub fn mock_constants<'a, P: IPairingReference, E: IEncoderAdapter>(
    _deps: &ConstantsDeps<'a, P, E>,
    _params: ConstantsParams,
    _payload: ConstantsPayload<'_>,
) -> ConstantsReturn {
    Ok(build_constants_success_return(Default::default()))
}

#[derive(Default)]
pub struct ConstantsCaseDepsOverrides;

pub fn build_constants_case_deps<C: IConstantsCaseConsumer>(
    consumer: C,
    _overrides: ConstantsCaseDepsOverrides,
) -> ConstantsCaseDeps<C> {
    ConstantsCaseDeps { consumer }
}

#[derive(Default)]
pub struct ConstantsChainFormsCaseParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_constants_chain_forms_case_params(
    overrides: ConstantsChainFormsCaseParamsOverrides,
) -> ConstantsChainFormsCaseParams {
    ConstantsChainFormsCaseParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::EvmV1),
    }
}

#[derive(Default)]
pub struct ConstantsCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub encoding: Option<CreateEncodingParams>,
    pub chain_forms: Option<ConstantsChainFormsCaseParams>,
}

pub fn build_constants_case_params(overrides: ConstantsCaseParamsOverrides) -> ConstantsCaseParams {
    ConstantsCaseParams {
        pairing: overrides
            .pairing
            .unwrap_or_else(|| build_create_pairing_params(Default::default())),
        encoding: overrides
            .encoding
            .unwrap_or_else(|| build_create_encoding_params(Default::default())),
        chain_forms: overrides
            .chain_forms
            .unwrap_or_else(|| build_constants_chain_forms_case_params(Default::default())),
    }
}

#[derive(Default)]
pub struct ConstantsCasePayloadOverrides;

pub fn build_constants_case_payload(
    _overrides: ConstantsCasePayloadOverrides,
) -> ConstantsCasePayload {
    ConstantsCasePayload
}

#[derive(Default)]
pub struct ConsumeConstantsCaseParamsOverrides;

pub fn build_consume_constants_case_params(
    _overrides: ConsumeConstantsCaseParamsOverrides,
) -> ConsumeConstantsCaseParams {
    ConsumeConstantsCaseParams
}

pub fn build_consume_constants_case_payload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
>(
    pairing: &'a P,
    encoder: &'a E,
    forms: &'a F,
    pairing_declaration: &'a PairingDeclaration,
    chain_forms_declaration: &'a ChainFormsDeclaration,
) -> ConsumeConstantsCasePayload<'a, P, E, F> {
    ConsumeConstantsCasePayload {
        pairing,
        encoder,
        forms,
        pairing_declaration,
        chain_forms_declaration,
    }
}

#[derive(Default)]
pub struct ConstantsCaseSuccessReturnOverrides;

pub fn build_constants_case_success_return<O>(
    output: O,
    _overrides: ConstantsCaseSuccessReturnOverrides,
) -> ConstantsCaseSuccessReturn<O> {
    ConstantsCaseSuccessReturn { output }
}

struct CaseAtPairing<'a, C: IConstantsCaseConsumer> {
    pub consumer: &'a C,
    pub encoding: CreateEncodingParams,
    pub chain_forms: ConstantsChainFormsCaseParams,
}

impl<C: IConstantsCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = ConstantsCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        _params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        let admission_deps = build_admit_pairing_composition_deps(
            lookup_pairing_declaration,
            AdmitPairingCompositionDepsOverrides,
        );
        let admission_params =
            build_admit_pairing_composition_params(AdmitPairingCompositionParamsOverrides {
                identifier: Some(payload.declaration.concrete),
                required_curve: Some(payload.declaration.curve),
                required_verifier_group_arithmetic: Some(
                    payload.declaration.verifier_group_arithmetic,
                ),
                required_precompile_encodings: Some(vec![payload.declaration.precompile_encoding]),
                required_target_group_encoding: Some(payload.declaration.target_group_encoding),
            });
        if let Err(error) = admit_pairing_composition(
            &admission_deps,
            admission_params,
            build_admit_pairing_composition_payload(Default::default()),
        ) {
            return Err(ConstantsCaseErrorReturn::Pairing(
                CreatePairingErrorReturn::Composition(error),
            ));
        }
        let lookup_deps = build_lookup_pairing_declaration_deps(Default::default());
        let lookup_params =
            build_lookup_pairing_declaration_params(LookupPairingDeclarationParamsOverrides {
                concrete: Some(payload.declaration.concrete),
            });
        let _ = lookup_pairing_declaration(
            &lookup_deps,
            lookup_params,
            build_lookup_pairing_declaration_payload(Default::default()),
        );
        let encoding_params = build_create_encoding_params(CreateEncodingParamsOverrides {
            selection: Some(self.encoding.selection),
        });
        let encoding_deps = build_create_encoding_deps(
            CaseAtEncoding {
                consumer: self.consumer,
                pairing: &payload.adapter,
                pairing_declaration: &payload.declaration,
                chain_forms: build_constants_chain_forms_case_params(
                    ConstantsChainFormsCaseParamsOverrides {
                        concrete: Some(self.chain_forms.concrete),
                        identifier: Some(self.chain_forms.identifier),
                    },
                ),
            },
            CreateEncodingDepsOverrides {
                lookup: Some(lookup_encoding_declaration),
            },
        );
        match create_encoding(
            &encoding_deps,
            encoding_params,
            build_create_encoding_payload(Default::default()),
        ) {
            Err(error) => Err(ConstantsCaseErrorReturn::Encoding(error)),
            Ok(success) => success.output,
        }
    }
}

struct CaseAtEncoding<'a, 'p, C: IConstantsCaseConsumer, P: IPairingArithmetic + IPairingReference>
{
    pub consumer: &'a C,
    pub pairing: &'p P,
    pub pairing_declaration: &'p PairingDeclaration,
    pub chain_forms: ConstantsChainFormsCaseParams,
}

impl<C: IConstantsCaseConsumer, P: IPairingArithmetic + IPairingReference> IEncodingConsumer
    for CaseAtEncoding<'_, '_, C, P>
{
    type Output = ConstantsCaseReturn<C::Output>;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        let lookup_deps = build_lookup_encoding_declaration_deps(Default::default());
        let lookup_params =
            build_lookup_encoding_declaration_params(LookupEncodingDeclarationParamsOverrides {
                concrete: Some(payload.declaration.concrete),
            });
        let _ = lookup_encoding_declaration(
            &lookup_deps,
            lookup_params,
            build_lookup_encoding_declaration_payload(Default::default()),
        );
        let chain_forms_params = build_create_chain_forms_params(CreateChainFormsParamsOverrides {
            concrete: Some(self.chain_forms.concrete),
            identifier: Some(self.chain_forms.identifier),
            encoder: Some(payload.declaration.concrete),
        });
        let admit_deps =
            build_admit_chain_forms_composition_deps(AdmitChainFormsCompositionDepsOverrides {
                lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                lookup_encoding_declaration: Some(lookup_encoding_declaration),
            });
        let chain_forms_deps = build_create_chain_forms_deps(
            CaseAtChainForms {
                consumer: self.consumer,
                pairing: self.pairing,
                pairing_declaration: self.pairing_declaration,
                encoder: &payload.adapter,
                encoder_concrete: payload.declaration.concrete,
            },
            &payload.adapter,
            CreateChainFormsDepsOverrides {
                lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                admit_chain_forms_composition: Some(admit_chain_forms_composition),
                admit_chain_forms_composition_deps: Some(admit_deps),
            },
        );
        match create_chain_forms(
            &chain_forms_deps,
            chain_forms_params,
            build_create_chain_forms_payload(Default::default()),
        ) {
            Err(error) => Err(ConstantsCaseErrorReturn::ChainForms(error)),
            Ok(success) => success.output,
        }
    }
}

struct CaseAtChainForms<
    'a,
    'p,
    C: IConstantsCaseConsumer,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
> {
    pub consumer: &'a C,
    pub pairing: &'p P,
    pub pairing_declaration: &'p PairingDeclaration,
    pub encoder: &'a E,
    pub encoder_concrete: EncodingConcrete,
}

impl<
    C: IConstantsCaseConsumer,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
> IChainFormsConsumer for CaseAtChainForms<'_, '_, C, P, E>
{
    type Output = ConstantsCaseReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        let admit_deps =
            build_admit_chain_forms_composition_deps(AdmitChainFormsCompositionDepsOverrides {
                lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                lookup_encoding_declaration: Some(lookup_encoding_declaration),
            });
        let admit_params =
            build_admit_chain_forms_composition_params(AdmitChainFormsCompositionParamsOverrides {
                concrete: Some(payload.declaration.concrete),
                required_forms: Some(payload.declaration.identifier),
                encoder: Some(self.encoder_concrete),
            });
        if let Err(error) = admit_chain_forms_composition(
            &admit_deps,
            admit_params,
            build_admit_chain_forms_composition_payload(Default::default()),
        ) {
            return Err(ConstantsCaseErrorReturn::ChainForms(
                CreateChainFormsErrorReturn::Composition(error),
            ));
        }
        let lookup_deps = build_lookup_chain_forms_declaration_deps(Default::default());
        let lookup_params = build_lookup_chain_forms_declaration_params(
            LookupChainFormsDeclarationParamsOverrides {
                concrete: Some(payload.declaration.concrete),
            },
        );
        let _ = lookup_chain_forms_declaration(
            &lookup_deps,
            lookup_params,
            build_lookup_chain_forms_declaration_payload(Default::default()),
        );
        Ok(ConstantsCaseSuccessReturn {
            output: self.consumer.consume_constants_case(
                build_consume_constants_case_params(Default::default()),
                build_consume_constants_case_payload(
                    self.pairing,
                    self.encoder,
                    &payload.forms,
                    self.pairing_declaration,
                    &payload.declaration,
                ),
            ),
        })
    }
}

pub fn run_constants_case<C: IConstantsCaseConsumer>(
    deps: &ConstantsCaseDeps<C>,
    params: ConstantsCaseParams,
    _payload: ConstantsCasePayload,
) -> ConstantsCaseReturn<C::Output> {
    let admit_pairing_composition_deps = build_admit_pairing_composition_deps(
        lookup_pairing_declaration,
        AdmitPairingCompositionDepsOverrides,
    );
    let pairing_deps = build_create_pairing_deps(
        CaseAtPairing {
            consumer: &deps.consumer,
            encoding: params.encoding,
            chain_forms: params.chain_forms,
        },
        lookup_pairing_declaration,
        admit_pairing_composition,
        admit_pairing_composition_deps,
        Default::default(),
    );
    match create_pairing(&pairing_deps, params.pairing, CreatePairingPayload) {
        Err(error) => Err(ConstantsCaseErrorReturn::Pairing(error)),
        Ok(success) => success.output,
    }
}
