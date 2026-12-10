use chain::{ICreateChainAdapter, ILookupChainDeclarationAdapter};
use chain_forms::ICreateChainFormsAdapter;
use encoding::ICreateEncodingAdapter;
use envelope::{ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter};
use hash_to_scalar::ICreateHashToScalarAdapter;
use kem::ICreateKemAdapter;
use pairing::{
    CreatePairingErrorReturn, ICreatePairingAdapter, ILookupPairingDeclarationAdapter,
    PairingConcrete, TargetGroupEncodingIdentifier,
};
use proof::ICreateDeliveryProofAdapter;
use random::{CreateRandomSourceErrorReturn, ICreateRandomSourceAdapter};

use super::admit_contexts::provides::IAdmitContextsAdapter;
use super::pairing_consumer::provides::PairingConsumerErrorReturn;
use crate::benchmark::provides::{PairingBenchmarkErrorReturn, PairingBenchmarkSuccessReturn};
use crate::config::provides::{AdmittedEncoding, HarnessConfiguration};
use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    EmittedFile, IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter,
    ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::{DeliveryMeasurement, IMeasureAdapter};
use crate::report::provides::{IReportAdapter, ReportErrorReturn, ReportSuccessReturn, ReportText};
use crate::verifier::provides::{
    IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter, ILookupVerifierDeclarationAdapter,
};

pub struct RunDeps<
    'a,
    Crs: ICreateRandomSourceAdapter,
    Lc: ILookupChainDeclarationAdapter,
    Lp: ILookupPairingDeclarationAdapter,
    Cp: ICreatePairingAdapter,
    Rp: IReportAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    Le: ILookupEnvelopeDeclarationAdapter,
    Cd: ICreateDeliveryProofAdapter,
    Ck: ICreateKeyAgreementAdapter,
    Ac: IAdmitContextsAdapter,
    Ckm: ICreateKemAdapter,
    Cc: ICreateChainAdapter,
    Cf: ICreateChainFormsAdapter,
    Chs: ICreateHashToScalarAdapter,
    Lv: ILookupVerifierDeclarationAdapter,
    Ce: ICreateEncodingAdapter,
> {
    pub create_random_source: &'a Crs,
    pub lookup_chain_declaration: &'a Lc,
    pub lookup_pairing_declaration: &'a Lp,
    pub create_pairing: &'a Cp,
    pub report: &'a Rp,
    pub mint_adapter: &'a M,
    pub transfer_adapter: &'a T,
    pub measure: &'a Me,
    pub lookup_generate_declaration: &'a Lg,
    pub admit_verifier_composition: &'a Av,
    pub admit_generate_composition: &'a Ag,
    pub create_generate: &'a Cg,
    pub create_verifier: &'a Cv,
    pub lookup_envelope_declaration: &'a Le,
    pub create_delivery_proof: &'a Cd,
    pub create_key_agreement: &'a Ck,
    pub admit_contexts: &'a Ac,
    pub create_kem: &'a Ckm,
    pub create_chain: &'a Cc,
    pub create_chain_forms: &'a Cf,
    pub create_hash_to_scalar: &'a Chs,
    pub lookup_verifier_declaration: &'a Lv,
    pub create_encoding: &'a Ce,
}

#[derive(Clone, Copy, Debug)]
pub struct RunParams;

#[derive(Clone)]
pub struct RunPayload {
    pub configuration: HarnessConfiguration,
}

pub(super) struct RandomSourceStage<
    'a,
    'd,
    Crs: ICreateRandomSourceAdapter,
    Lc: ILookupChainDeclarationAdapter,
    Lp: ILookupPairingDeclarationAdapter,
    Cp: ICreatePairingAdapter,
    Rp: IReportAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    Le: ILookupEnvelopeDeclarationAdapter,
    Cd: ICreateDeliveryProofAdapter,
    Ck: ICreateKeyAgreementAdapter,
    Ac: IAdmitContextsAdapter,
    Ckm: ICreateKemAdapter,
    Cc: ICreateChainAdapter,
    Cf: ICreateChainFormsAdapter,
    Chs: ICreateHashToScalarAdapter,
    Lv: ILookupVerifierDeclarationAdapter,
    Ce: ICreateEncodingAdapter,
> {
    pub(super) deps: &'d RunDeps<
        'a,
        Crs,
        Lc,
        Lp,
        Cp,
        Rp,
        M,
        T,
        Me,
        Lg,
        Av,
        Ag,
        Cg,
        Cv,
        Le,
        Cd,
        Ck,
        Ac,
        Ckm,
        Cc,
        Cf,
        Chs,
        Lv,
        Ce,
    >,
    pub(super) configuration: &'d HarnessConfiguration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunPairOutcome {
    pub concrete: PairingConcrete,
    pub target_group_encoding: TargetGroupEncodingIdentifier,
    pub measurement: PairingBenchmarkSuccessReturn,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PairOutcome {
    Completed(RunPairOutcome),
    Incompatible {
        concrete: PairingConcrete,
        target_group_encoding: TargetGroupEncodingIdentifier,
        refusal: CreatePairingErrorReturn,
    },
    Refused {
        concrete: PairingConcrete,
        target_group_encoding: TargetGroupEncodingIdentifier,
        refusal: RunPairRefusal,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum RunPairRefusal {
    Benchmark(PairingBenchmarkErrorReturn),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunCellOutcome {
    pub concrete: PairingConcrete,
    pub target_group_encoding: TargetGroupEncodingIdentifier,
    pub encoding: AdmittedEncoding,
    pub files: Vec<EmittedFile>,
    pub measurement: DeliveryMeasurement,
    pub report: ReportSuccessReturn,
}

#[derive(Debug)]
pub enum CellOutcome {
    Completed(RunCellOutcome),
    Incompatible {
        concrete: PairingConcrete,
        target_group_encoding: TargetGroupEncodingIdentifier,
        encoding: AdmittedEncoding,
        refusal: CreatePairingErrorReturn,
    },
    Refused {
        concrete: PairingConcrete,
        target_group_encoding: TargetGroupEncodingIdentifier,
        encoding: AdmittedEncoding,
        refusal: RunCellRefusal,
    },
}

#[derive(Debug)]
pub enum RunCellRefusal {
    PairingConsumer(PairingConsumerErrorReturn),
    Report(ReportErrorReturn),
}

#[derive(Debug)]
pub struct RunCurveOutcome {
    pub label: ReportText,
    pub files: Vec<EmittedFile>,
    pub measurement: DeliveryMeasurement,
    pub report: ReportSuccessReturn,
}

#[derive(Debug)]
pub struct RunSuccessReturn {
    pub benchmarks: Vec<PairOutcome>,
    pub cells: Vec<CellOutcome>,
}

#[derive(Debug)]
pub enum RunErrorReturn {
    RandomSource(CreateRandomSourceErrorReturn),
    Cells {
        benchmarks: Vec<PairOutcome>,
        cells: Vec<CellOutcome>,
    },
}

pub type RunReturn = Result<RunSuccessReturn, RunErrorReturn>;

pub type RunFn<
    'a,
    Crs,
    Lc,
    Lp,
    Cp,
    Rp,
    M,
    T,
    Me,
    Lg,
    Av,
    Ag,
    Cg,
    Cv,
    Le,
    Cd,
    Ck,
    Ac,
    Ckm,
    Cc,
    Cf,
    Chs,
    Lv,
    Ce,
> = fn(
    &RunDeps<
        'a,
        Crs,
        Lc,
        Lp,
        Cp,
        Rp,
        M,
        T,
        Me,
        Lg,
        Av,
        Ag,
        Cg,
        Cv,
        Le,
        Cd,
        Ck,
        Ac,
        Ckm,
        Cc,
        Cf,
        Chs,
        Lv,
        Ce,
    >,
    RunParams,
    RunPayload,
) -> RunReturn;
