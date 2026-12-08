use pairing::{CreatePairingErrorReturn, PairingConcrete, TargetGroupEncodingIdentifier};
use random::CreateRandomSourceErrorReturn;

use super::pairing_consumer::provides::PairingConsumerErrorReturn;
use crate::benchmark::provides::{PairingBenchmarkErrorReturn, PairingBenchmarkSuccessReturn};
use crate::config::provides::{AdmittedEncoding, HarnessConfiguration};
use crate::generate::provides::EmittedFile;
use crate::measure::provides::DeliveryMeasurement;
use crate::report::provides::{ReportErrorReturn, ReportSuccessReturn, ReportText};

#[derive(Clone, Copy, Debug)]
pub struct RunDeps;

#[derive(Clone, Copy, Debug)]
pub struct RunParams;

#[derive(Clone)]
pub struct RunPayload {
    pub configuration: HarnessConfiguration,
}

pub(super) struct RandomSourceStage<'a> {
    pub(super) configuration: &'a HarnessConfiguration,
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

pub type RunFn = fn(&RunDeps, RunParams, RunPayload) -> RunReturn;
