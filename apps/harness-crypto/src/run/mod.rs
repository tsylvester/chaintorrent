mod admit_contexts;
mod chain_consumer;
mod chain_forms_consumer;
mod delivery_proof_consumer;
mod encoding_consumer;
mod generate_consumer;
#[cfg(test)]
mod integration_test;
mod interface;
mod kem_consumer;
mod key_agreement_consumer;
#[cfg(any(test, feature = "mocks"))]
mod mock;
mod pairing_consumer;
pub mod provides;
#[cfg(test)]
mod test_basic;
#[cfg(test)]
mod test_error;
mod verifier_consumer;

use chain::{
    ICreateChainAdapter, ILookupChainDeclarationAdapter, LookupChainDeclarationParams,
    LookupChainDeclarationPayload, LookupChainDeclarationSuccessReturn,
};
use chain_forms::ICreateChainFormsAdapter;
use encoding::ICreateEncodingAdapter;
use envelope::{ICreateKeyAgreementAdapter, ILookupEnvelopeDeclarationAdapter};
use hash_to_scalar::ICreateHashToScalarAdapter;
use kem::ICreateKemAdapter;
use pairing::{
    CreatePairingAdapterPayload, CreatePairingParams, ICreatePairingAdapter,
    ILookupPairingDeclarationAdapter, LookupPairingDeclarationParams,
    LookupPairingDeclarationPayload, LookupPairingDeclarationSuccessReturn,
};
use proof::ICreateDeliveryProofAdapter;
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceAdapterPayload,
    CreateRandomSourceParams, CreateRandomSourceSuccessReturn, ICreateRandomSourceAdapter,
    IRandomSourceAdapter, IRandomSourceConsumer,
};

use crate::benchmark::provides::{PairingBenchmark, PairingBenchmarkConstructorParams};
use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter, ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::IMeasureAdapter;
use crate::report::provides::{IReportAdapter, ReportParams, ReportPayload};
use crate::run::provides::{
    IAdmitContextsAdapter, PairingConsumer, PairingConsumerConstructorParams,
};
use crate::verifier::provides::{
    IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter, ILookupVerifierDeclarationAdapter,
};
use interface::{
    CellOutcome, PairOutcome, RandomSourceStage, RunCellOutcome, RunCellRefusal, RunDeps,
    RunErrorReturn, RunFn, RunPairOutcome, RunPairRefusal, RunParams, RunPayload, RunReturn,
    RunSuccessReturn,
};

pub fn run<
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
>(
    deps: &RunDeps<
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
    _params: RunParams,
    payload: RunPayload,
) -> RunReturn {
    let _: RunFn<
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
    > = run;
    match deps.create_random_source.create_random_source(
        CreateRandomSourceParams {
            kind: payload.configuration.selections.random_source,
        },
        CreateRandomSourceAdapterPayload {
            consumer: RandomSourceStage {
                deps,
                configuration: &payload.configuration,
            },
        },
    ) {
        Ok(CreateRandomSourceSuccessReturn { output }) => output,
        Err(error) => Err(RunErrorReturn::RandomSource(error)),
    }
}

impl<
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
> IRandomSourceConsumer
    for RandomSourceStage<
        '_,
        '_,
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
    >
{
    type Output = RunReturn;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        source_payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let configuration = self.configuration;
        let Ok(LookupChainDeclarationSuccessReturn {
            declaration: chain_declaration,
        }) = self.deps.lookup_chain_declaration.lookup_chain_declaration(
            LookupChainDeclarationParams {
                identifier: configuration.selections.chain.identifier,
            },
            LookupChainDeclarationPayload,
        );
        let mut benchmarks = Vec::new();
        let mut cells = Vec::new();
        for concrete in configuration.selections.pairing_concretes.iter().copied() {
            let Ok(LookupPairingDeclarationSuccessReturn {
                declaration: pairing_declaration,
            }) = self
                .deps
                .lookup_pairing_declaration
                .lookup_pairing_declaration(
                    LookupPairingDeclarationParams { concrete },
                    LookupPairingDeclarationPayload,
                );
            for target_group_encoding in configuration
                .selections
                .target_group_encodings
                .iter()
                .copied()
            {
                let Ok(consumer) = PairingBenchmark::try_new(PairingBenchmarkConstructorParams {
                    random: &source_payload.source,
                    iterations: configuration.benchmark_iterations,
                });
                match self.deps.create_pairing.create_pairing(
                    CreatePairingParams {
                        concrete,
                        required_curve: pairing_declaration.curve,
                        required_verifier_group_arithmetic: pairing_declaration
                            .verifier_group_arithmetic,
                        required_precompile_encodings: chain_declaration
                            .precompile_encodings
                            .to_vec(),
                        required_target_group_encoding: target_group_encoding,
                    },
                    CreatePairingAdapterPayload { consumer },
                ) {
                    Err(error) => benchmarks.push(PairOutcome::Incompatible {
                        concrete,
                        target_group_encoding,
                        refusal: error,
                    }),
                    Ok(success) => match success.output {
                        Ok(measurement) => {
                            benchmarks.push(PairOutcome::Completed(RunPairOutcome {
                                concrete,
                                target_group_encoding,
                                measurement,
                            }))
                        }
                        Err(error) => benchmarks.push(PairOutcome::Refused {
                            concrete,
                            target_group_encoding,
                            refusal: RunPairRefusal::Benchmark(error),
                        }),
                    },
                }
                for cell_encoding in configuration.selections.encodings.iter().copied() {
                    let Ok(consumer) = PairingConsumer::try_new(PairingConsumerConstructorParams {
                        random: &source_payload.source,
                        mint_adapter: self.deps.mint_adapter,
                        transfer_adapter: self.deps.transfer_adapter,
                        measure: self.deps.measure,
                        lookup_generate_declaration: self.deps.lookup_generate_declaration,
                        admit_verifier_composition: self.deps.admit_verifier_composition,
                        admit_generate_composition: self.deps.admit_generate_composition,
                        create_generate: self.deps.create_generate,
                        create_verifier: self.deps.create_verifier,
                        lookup_envelope_declaration: self.deps.lookup_envelope_declaration,
                        create_delivery_proof: self.deps.create_delivery_proof,
                        create_key_agreement: self.deps.create_key_agreement,
                        admit_contexts: self.deps.admit_contexts,
                        create_kem: self.deps.create_kem,
                        create_chain: self.deps.create_chain,
                        create_chain_forms: self.deps.create_chain_forms,
                        create_hash_to_scalar: self.deps.create_hash_to_scalar,
                        lookup_verifier_declaration: self.deps.lookup_verifier_declaration,
                        create_encoding: self.deps.create_encoding,
                        statements: &configuration.statements,
                        identities: &configuration.identities,
                        hash_to_scalar: configuration.selections.hash_to_scalar,
                        encoding: cell_encoding,
                        chain_forms: configuration.selections.chain_forms,
                        kem: configuration.selections.kem,
                        key_agreement: configuration.selections.key_agreement,
                        delivery_proof: configuration.selections.delivery_proof.concrete,
                        chain: configuration.selections.chain.selection.clone(),
                        generate: configuration.generate.clone(),
                        verifier: configuration.selections.verifier.clone(),
                        deployment_records: &configuration.deployment_records,
                        statement_version: configuration
                            .selections
                            .delivery_proof
                            .statement_version,
                        iterations: configuration.measurement.iterations,
                    });
                    let output = match self.deps.create_pairing.create_pairing(
                        CreatePairingParams {
                            concrete,
                            required_curve: pairing_declaration.curve,
                            required_verifier_group_arithmetic: pairing_declaration
                                .verifier_group_arithmetic,
                            required_precompile_encodings: chain_declaration
                                .precompile_encodings
                                .to_vec(),
                            required_target_group_encoding: target_group_encoding,
                        },
                        CreatePairingAdapterPayload { consumer },
                    ) {
                        Ok(success) => success.output,
                        Err(error) => {
                            cells.push(CellOutcome::Incompatible {
                                concrete,
                                target_group_encoding,
                                encoding: cell_encoding,
                                refusal: error,
                            });
                            continue;
                        }
                    };
                    let success = match output {
                        Ok(success) => success,
                        Err(error) => {
                            cells.push(CellOutcome::Refused {
                                concrete,
                                target_group_encoding,
                                encoding: cell_encoding,
                                refusal: RunCellRefusal::PairingConsumer(error),
                            });
                            continue;
                        }
                    };
                    match self.deps.report.report_cell(
                        ReportParams {
                            destinations: configuration.output.report_destinations.clone(),
                        },
                        ReportPayload {
                            measurement: success.measurement.clone(),
                            curve: pairing_declaration.curve,
                            pairing_concrete: concrete,
                            encoding: cell_encoding.concrete,
                            conditions: configuration.measurement.conditions.clone(),
                            defaults: configuration.report.defaults.clone(),
                            adjustment: configuration.report.adjustment.clone(),
                        },
                    ) {
                        Ok(report) => cells.push(CellOutcome::Completed(RunCellOutcome {
                            concrete,
                            target_group_encoding,
                            encoding: cell_encoding,
                            files: success.files,
                            measurement: success.measurement,
                            report,
                        })),
                        Err(error) => cells.push(CellOutcome::Refused {
                            concrete,
                            target_group_encoding,
                            encoding: cell_encoding,
                            refusal: RunCellRefusal::Report(error),
                        }),
                    }
                }
            }
        }
        let refused = benchmarks
            .iter()
            .any(|outcome| matches!(outcome, PairOutcome::Refused { .. }))
            || cells
                .iter()
                .any(|outcome| matches!(outcome, CellOutcome::Refused { .. }));
        if refused {
            Err(RunErrorReturn::Cells { benchmarks, cells })
        } else {
            Ok(RunSuccessReturn { benchmarks, cells })
        }
    }
}
