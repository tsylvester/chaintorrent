use core::num::NonZeroU32;
use std::path::PathBuf;

use encoding::EncodingConcrete;
use pairing::{PairingConcrete, PairingCurve};

use crate::measure::provides::DeliveryMeasurement;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportText {
    pub(super) text: String,
}

pub struct ReportTextConstructorParams {
    pub text: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReportTextTryNewErrorReturn {
    Empty,
}

pub type ReportTextTryNewReturn = Result<ReportText, ReportTextTryNewErrorReturn>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportDestination {
    StandardOutput,
    File { path: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportDefaults {
    pub piece_group_size: NonZeroU32,
    pub primary_curve: PairingCurve,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportAdjustment {
    pub piece_group_size: Option<NonZeroU32>,
    pub primary_curve: Option<PairingCurve>,
}

#[derive(Clone, Copy, Debug)]
pub struct ReportDeps;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportParams {
    pub destinations: Vec<ReportDestination>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportPayload {
    pub measurement: DeliveryMeasurement,
    pub curve: PairingCurve,
    pub pairing_concrete: PairingConcrete,
    pub encoding: EncodingConcrete,
    pub conditions: ReportText,
    pub defaults: ReportDefaults,
    pub adjustment: Option<ReportAdjustment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportSuccessReturn {
    pub document: String,
}

#[derive(Debug)]
pub enum ReportErrorReturn {
    File {
        path: PathBuf,
        error: std::io::Error,
    },
    StandardOutput(std::io::Error),
}

pub type ReportReturn = Result<ReportSuccessReturn, ReportErrorReturn>;

pub type ReportFn = fn(&ReportDeps, ReportParams, ReportPayload) -> ReportReturn;

pub trait IReportAdapter {
    fn report_cell(&self, params: ReportParams, payload: ReportPayload) -> ReportReturn;
}

pub struct ReportAdapter;

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockIReportAdapterFailureMode {
    NoFailure,
    FileRefused,
}
