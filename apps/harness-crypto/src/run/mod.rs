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
    LookupChainDeclarationDeps, LookupChainDeclarationParams, LookupChainDeclarationPayload,
    LookupChainDeclarationSuccessReturn, lookup_chain_declaration,
};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, CreatePairingDeps, CreatePairingParams, CreatePairingPayload,
    LookupPairingDeclarationDeps, LookupPairingDeclarationParams, LookupPairingDeclarationPayload,
    LookupPairingDeclarationSuccessReturn, admit_pairing_composition, create_pairing,
    lookup_pairing_declaration,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceDeps,
    CreateRandomSourceParams, CreateRandomSourcePayload, CreateRandomSourceSuccessReturn,
    IRandomSourceAdapter, IRandomSourceConsumer, create_random_source,
};

use crate::benchmark::provides::{PairingBenchmark, PairingBenchmarkConstructorParams};
use crate::report::provides::{ReportDeps, ReportParams, ReportPayload, report};
use crate::run::provides::{PairingConsumer, PairingConsumerConstructorParams};
use interface::{
    CellOutcome, PairOutcome, RandomSourceStage, RunCellOutcome, RunCellRefusal, RunDeps,
    RunErrorReturn, RunFn, RunPairOutcome, RunPairRefusal, RunParams, RunPayload, RunReturn,
    RunSuccessReturn,
};

pub fn run(_deps: &RunDeps, _params: RunParams, payload: RunPayload) -> RunReturn {
    let _: RunFn = run;
    match create_random_source(
        &CreateRandomSourceDeps {
            consumer: RandomSourceStage {
                configuration: &payload.configuration,
            },
        },
        CreateRandomSourceParams {
            kind: payload.configuration.selections.random_source,
        },
        CreateRandomSourcePayload,
    ) {
        Ok(CreateRandomSourceSuccessReturn { output }) => output,
        Err(error) => Err(RunErrorReturn::RandomSource(error)),
    }
}

impl IRandomSourceConsumer for RandomSourceStage<'_> {
    type Output = RunReturn;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        source_payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let configuration = self.configuration;
        let Ok(LookupChainDeclarationSuccessReturn {
            declaration: chain_declaration,
        }) = lookup_chain_declaration(
            &LookupChainDeclarationDeps,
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
            }) = lookup_pairing_declaration(
                &LookupPairingDeclarationDeps,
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
                match create_pairing(
                    &CreatePairingDeps {
                        consumer,
                        lookup_pairing_declaration,
                        admit_pairing_composition,
                        admit_pairing_composition_deps: ADMIT_PAIRING_COMPOSITION_DEPS,
                    },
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
                    CreatePairingPayload,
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
                        statements: &configuration.statements,
                        identities: &configuration.identities,
                        hash_to_scalar: configuration.selections.hash_to_scalar,
                        encoding: cell_encoding,
                        chain_forms: configuration.selections.chain_forms,
                        kem: configuration.selections.kem,
                        key_agreement: configuration.selections.key_agreement.clone(),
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
                    let output = match create_pairing(
                        &CreatePairingDeps {
                            consumer,
                            lookup_pairing_declaration,
                            admit_pairing_composition,
                            admit_pairing_composition_deps: ADMIT_PAIRING_COMPOSITION_DEPS,
                        },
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
                        CreatePairingPayload,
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
                    match report(
                        &ReportDeps,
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
