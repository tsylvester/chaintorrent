use std::ffi::OsString;
use std::process::ExitCode;

use chain::{CreateChainAdapter, LookupChainDeclarationAdapter};
use chain_forms::CreateChainFormsAdapter;
use encoding::CreateEncodingAdapter;
use envelope::{CreateKeyAgreementAdapter, LookupEnvelopeDeclarationAdapter};
use harness_crypto::{
    AdmitContextsAdapter, AdmitGenerateCompositionAdapter, AdmitVerifierCompositionAdapter,
    ConfigDeps, ConfigParams, ConfigPayload, ConfigSuccessReturn, CreateGenerateAdapter,
    CreateVerifierAdapter, LookupGenerateDeclarationAdapter, LookupVerifierDeclarationAdapter,
    MeasureAdapter, MintAdapter, OutputDeps, OutputParams, OutputPayload, ReportAdapter, RunDeps,
    RunParams, RunPayload, SHIPPED_DEFAULTS, TransferAdapter, admit_generate, admit_output,
    admit_selections, admit_statements, config, layers, output, run,
};
use hash_to_scalar::CreateHashToScalarAdapter;
use kem::CreateKemAdapter;
use pairing::{CreatePairingAdapter, LookupPairingDeclarationAdapter};
use proof::CreateDeliveryProofAdapter;
use random::CreateRandomSourceAdapter;

fn main() -> ExitCode {
    let configuration = match config(
        &ConfigDeps {
            layers,
            admit_selections,
            admit_statements,
            admit_generate,
            admit_output,
        },
        ConfigParams {
            arguments: std::env::args_os().collect::<Vec<OsString>>(),
        },
        ConfigPayload {
            defaults: SHIPPED_DEFAULTS.to_owned(),
        },
    ) {
        Ok(ConfigSuccessReturn { configuration }) => configuration,
        Err(error) => {
            eprintln!("{error:?}");
            return ExitCode::FAILURE;
        }
    };

    let destinations = configuration.output.destinations.clone();
    let outcome = run(
        &RunDeps {
            create_random_source: &CreateRandomSourceAdapter,
            lookup_chain_declaration: &LookupChainDeclarationAdapter,
            lookup_pairing_declaration: &LookupPairingDeclarationAdapter,
            create_pairing: &CreatePairingAdapter,
            report: &ReportAdapter,
            mint_adapter: &MintAdapter,
            transfer_adapter: &TransferAdapter,
            measure: &MeasureAdapter,
            lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
            admit_verifier_composition: &AdmitVerifierCompositionAdapter,
            admit_generate_composition: &AdmitGenerateCompositionAdapter,
            create_generate: &CreateGenerateAdapter,
            create_verifier: &CreateVerifierAdapter,
            lookup_envelope_declaration: &LookupEnvelopeDeclarationAdapter,
            create_delivery_proof: &CreateDeliveryProofAdapter,
            create_key_agreement: &CreateKeyAgreementAdapter,
            admit_contexts: &AdmitContextsAdapter,
            create_kem: &CreateKemAdapter,
            create_chain: &CreateChainAdapter,
            create_chain_forms: &CreateChainFormsAdapter,
            create_hash_to_scalar: &CreateHashToScalarAdapter,
            lookup_verifier_declaration: &LookupVerifierDeclarationAdapter,
            create_encoding: &CreateEncodingAdapter,
        },
        RunParams,
        RunPayload { configuration },
    );
    let succeeded = outcome.is_ok();

    match output(
        &OutputDeps,
        OutputParams { destinations },
        OutputPayload { outcome },
    ) {
        Ok(_) => {
            if succeeded {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("{error:?}");
            ExitCode::FAILURE
        }
    }
}
