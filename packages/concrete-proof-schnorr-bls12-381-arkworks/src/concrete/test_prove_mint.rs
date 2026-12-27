//! Unit tests covering every `prove_mint` branch on [`super::SchnorrBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use entropy_port::port_substitute::EntropySubstituteInitialState;
use proof_port::call::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, IDeliveryProofValidSampleSource,
};
use proof_port::declaration::{
    DeliveryProofIdentifier, DeliveryProofOperationKind, DeliveryProofStagePlanParams,
};
use proof_port::error::DeliveryProofDisposition;
use proof_port::port::{
    DeliveryProofInvocationEnvelope, IDeliveryProofPort, ProveMintInput, ProveMintParams,
    ProveMintPayload, ProveTransferInput, VerifyDeliveryInput, VerifyDeliveryParams,
    VerifyDeliveryPayload,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, ParameterSetFormDescriptor, ParameterSetProduct,
    ParameterSetProductConstructorParamsOverrides, build_parameter_set_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};

use crate::error::SchnorrBls12_381ArkworksError;

use super::test::{default_exec_context, deps_with_entropy_state, poll_ready};
use super::{
    SchnorrBls12_381ArkworksConcrete, SchnorrBls12_381ArkworksConcreteDepsOverrides,
    SchnorrBls12_381ArkworksConcreteParamsOverrides, SchnorrBls12_381ArkworksValidSampleSource,
    build_schnorr_bls12_381_arkworks_concrete, build_schnorr_bls12_381_arkworks_concrete_deps,
};

pub(super) fn default_concrete() -> SchnorrBls12_381ArkworksConcrete {
    build_schnorr_bls12_381_arkworks_concrete(
        build_schnorr_bls12_381_arkworks_concrete_deps(
            SchnorrBls12_381ArkworksConcreteDepsOverrides::default(),
        ),
        SchnorrBls12_381ArkworksConcreteParamsOverrides::default(),
    )
}

pub(super) fn sample_mint_input(
    purpose: DeliveryPurpose,
    credential_form: CredentialForm,
    seed: u64,
) -> ProveMintInput {
    let plan = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveMint,
        purpose,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    match SchnorrBls12_381ArkworksValidSampleSource.build_valid_envelope(
        BuildValidEnvelopeParams {
            identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            plan_params: plan,
        },
        BuildValidEnvelopePayload { sample_seed: seed },
    ) {
        DeliveryProofInvocationEnvelope::ProveMint(input) => input,
        DeliveryProofInvocationEnvelope::ProveTransfer(_)
        | DeliveryProofInvocationEnvelope::Verify(_) => {
            unreachable!("ProveMint plan must yield ProveMintInput")
        }
    }
}

pub(super) fn sample_transfer_input(
    purpose: DeliveryPurpose,
    credential_form: CredentialForm,
    seed: u64,
) -> ProveTransferInput {
    let plan = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveTransfer,
        purpose,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    match SchnorrBls12_381ArkworksValidSampleSource.build_valid_envelope(
        BuildValidEnvelopeParams {
            identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            plan_params: plan,
        },
        BuildValidEnvelopePayload { sample_seed: seed },
    ) {
        DeliveryProofInvocationEnvelope::ProveTransfer(input) => input,
        DeliveryProofInvocationEnvelope::ProveMint(_)
        | DeliveryProofInvocationEnvelope::Verify(_) => {
            unreachable!("ProveTransfer plan must yield ProveTransferInput")
        }
    }
}

pub(super) fn sample_verify_input(
    purpose: DeliveryPurpose,
    credential_form: CredentialForm,
    seed: u64,
) -> VerifyDeliveryInput {
    let plan = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::Verify,
        purpose,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    match SchnorrBls12_381ArkworksValidSampleSource.build_valid_envelope(
        BuildValidEnvelopeParams {
            identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            plan_params: plan,
        },
        BuildValidEnvelopePayload { sample_seed: seed },
    ) {
        DeliveryProofInvocationEnvelope::Verify(input) => input,
        DeliveryProofInvocationEnvelope::ProveMint(_)
        | DeliveryProofInvocationEnvelope::ProveTransfer(_) => {
            unreachable!("Verify plan must yield VerifyDeliveryInput")
        }
    }
}

/// Covers: CD-01, CR-09, BRANCH-PROVE-MINT-PRE-DECODE-ACCEPTANCE-REFUSAL
/// Contract: prove_mint refuses mismatched operation params before decoding or drawing entropy, lifting into DeliveryProofError with ValueRefusal, SchnorrBls12_381ArkworksError source, and unconsumed witness/wrap_coins intact.
/// Arrange: concrete instance, a valid Mint input, and ProveMintParams whose plan_params.operation is Verify.
/// Act: poll concrete.prove_mint(...) to completion and inspect disposition, downcast source, and unconsumed inputs.
/// Assert: returns Err(DeliveryProofError) with ValueRefusal, member_identifier == Some(SchnorrBls12_381Arkworks), recoverable SchnorrBls12_381ArkworksError, and both witness and wrap_coins recovered.
#[test]
fn prove_mint_pre_decode_acceptance_refusal_recovers_single_use_inputs() {
    // Arrange
    let concrete = default_concrete();
    let input = sample_mint_input(
        DeliveryPurpose::Mint,
        CredentialForm::BonehBoyenBls12_381Asset,
        1,
    );
    let bad_params = ProveMintParams {
        plan_params: DeliveryProofStagePlanParams {
            operation: DeliveryProofOperationKind::Verify,
            purpose: DeliveryPurpose::Mint,
            verifier_form: VerifierForm::SchnorrG2Direct,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
    };

    // Act
    let err = poll_ready(concrete.prove_mint(
        bad_params,
        ProveMintPayload {
            context: default_exec_context(1),
            input,
        },
    ))
    .expect_err("mismatched operation must fail pre-decode");

    // Assert
    assert_eq!(err.disposition(), DeliveryProofDisposition::ValueRefusal);
    assert_eq!(
        err.context().member_identifier,
        Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)
    );
    assert!(
        err.downcast_member_source::<SchnorrBls12_381ArkworksError>()
            .is_some()
    );
    let unconsumed = err.into_unconsumed_inputs();
    assert!(unconsumed.witness.is_some());
    assert!(unconsumed.wrap_coins.is_some());
} // prove_mint_pre_decode_acceptance_refusal_recovers_single_use_inputs

/// Covers: CD-01, CR-09, BRANCH-PROVE-MINT-ANCHOR-OR-STATEMENT-REFUSAL
/// Contract: prove_mint refuses an off-curve / mismatched ParameterSetProduct ahead of entropy draws and recovers unconsumed single-use inputs by move.
/// Arrange: valid Mint input with its parameter_set replaced by a non-curve placeholder BonehBoyenBls12_381Asset ParameterSetProduct.
/// Act: poll concrete.prove_mint(...) to completion.
/// Assert: returns ValueRefusal with SchnorrBls12_381ArkworksError source and both witness and wrap_coins recovered.
#[test]
fn prove_mint_anchor_refusal_recovers_single_use_inputs() {
    // Arrange
    let concrete = default_concrete();
    let mut input = sample_mint_input(
        DeliveryPurpose::Mint,
        CredentialForm::BonehBoyenBls12_381Asset,
        2,
    );
    let bad_param_set: ParameterSetProduct =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            view: None,
        });
    input.parameter_set = bad_param_set;
    let params = ProveMintParams {
        plan_params: DeliveryProofStagePlanParams {
            operation: DeliveryProofOperationKind::ProveMint,
            purpose: DeliveryPurpose::Mint,
            verifier_form: VerifierForm::SchnorrG2Direct,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
    };

    // Act
    let err = poll_ready(concrete.prove_mint(
        params,
        ProveMintPayload {
            context: default_exec_context(2),
            input,
        },
    ))
    .expect_err("invalid parameter set anchor must fail closed");

    // Assert
    assert_eq!(err.disposition(), DeliveryProofDisposition::ValueRefusal);
    assert!(
        err.downcast_member_source::<SchnorrBls12_381ArkworksError>()
            .is_some()
    );
    let unconsumed = err.into_unconsumed_inputs();
    assert!(unconsumed.witness.is_some());
    assert!(unconsumed.wrap_coins.is_some());
} // prove_mint_anchor_refusal_recovers_single_use_inputs

/// Covers: CD-01, CR-09, BRANCH-PROVE-MINT-ENTROPY-COLLABORATOR-FAILURE
/// Contract: prove_mint preserves EntropyError unchanged inside SchnorrBls12_381ArkworksError::Entropy on entropy collaborator failure and recovers unconsumed witness/wrap_coins intact.
/// Arrange: concrete wired with EntropySubstituteInitialState::AlwaysUnavailable and a valid Mint input.
/// Act: poll concrete.prove_mint(...) to completion and inspect disposition, downcast EntropyError, and unconsumed inputs.
/// Assert: returns PreEffectFailure with SchnorrBls12_381ArkworksError::Entropy(_) and both witness and wrap_coins recovered.
#[test]
fn prove_mint_entropy_failure_preserves_entropy_error_and_recovers_inputs() {
    // Arrange
    let deps = deps_with_entropy_state(EntropySubstituteInitialState::AlwaysUnavailable);
    let concrete = build_schnorr_bls12_381_arkworks_concrete(
        deps,
        SchnorrBls12_381ArkworksConcreteParamsOverrides::default(),
    );
    let input = sample_mint_input(
        DeliveryPurpose::Mint,
        CredentialForm::BonehBoyenBls12_381Asset,
        3,
    );
    let params = ProveMintParams {
        plan_params: DeliveryProofStagePlanParams {
            operation: DeliveryProofOperationKind::ProveMint,
            purpose: DeliveryPurpose::Mint,
            verifier_form: VerifierForm::SchnorrG2Direct,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
    };

    // Act
    let err = poll_ready(concrete.prove_mint(
        params,
        ProveMintPayload {
            context: default_exec_context(3),
            input,
        },
    ))
    .expect_err("faulted entropy source must fail closed");

    // Assert
    assert_eq!(
        err.disposition(),
        DeliveryProofDisposition::PreEffectFailure
    );
    let member_err = err
        .downcast_member_source::<SchnorrBls12_381ArkworksError>()
        .expect("member error downcasts to SchnorrBls12_381ArkworksError");
    assert!(member_err.entropy_error().is_some());
    let unconsumed = err.into_unconsumed_inputs();
    assert!(unconsumed.witness.is_some());
    assert!(unconsumed.wrap_coins.is_some());
} // prove_mint_entropy_failure_preserves_entropy_error_and_recovers_inputs

/// Covers: CD-01, CR-09, BRANCH-PROVE-MINT-WITNESS-OR-ARITHMETIC-REFUSAL
/// Contract: prove_mint refuses a witness from a different seed (violating R_M equations / ParameterSetDigestEquality) with ValueRefusal and recovers both single-use wrappers intact.
/// Arrange: Mint input from seed 10 paired with witness from seed 11.
/// Act: poll concrete.prove_mint(...) to completion.
/// Assert: returns ValueRefusal with SchnorrBls12_381ArkworksError source and both witness and wrap_coins recovered.
#[test]
fn prove_mint_witness_mismatch_refuses_and_recovers_inputs() {
    // Arrange
    let concrete = default_concrete();
    let mut input = sample_mint_input(
        DeliveryPurpose::Mint,
        CredentialForm::BonehBoyenBls12_381Asset,
        10,
    );
    let other = sample_mint_input(
        DeliveryPurpose::Mint,
        CredentialForm::BonehBoyenBls12_381Asset,
        11,
    );
    input.witness = other.witness;
    let params = ProveMintParams {
        plan_params: DeliveryProofStagePlanParams {
            operation: DeliveryProofOperationKind::ProveMint,
            purpose: DeliveryPurpose::Mint,
            verifier_form: VerifierForm::SchnorrG2Direct,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
    };

    // Act
    let err = poll_ready(concrete.prove_mint(
        params,
        ProveMintPayload {
            context: default_exec_context(10),
            input,
        },
    ))
    .expect_err("mismatched witness must fail R_M proving");

    // Assert
    assert_eq!(err.disposition(), DeliveryProofDisposition::ValueRefusal);
    assert!(
        err.downcast_member_source::<SchnorrBls12_381ArkworksError>()
            .is_some()
    );
    let unconsumed = err.into_unconsumed_inputs();
    assert!(unconsumed.witness.is_some());
    assert!(unconsumed.wrap_coins.is_some());
} // prove_mint_witness_mismatch_refuses_and_recovers_inputs

/// Covers: CD-01, CD-03, CR-09, E93, BRANCH-PROVE-MINT-SUCCESS, BRANCH-VERIFY-SUCCESS
/// Contract: prove_mint emits a SchnorrG2DirectMint proof with OutputEmission receipts for Mint and Replacement across Asset and Entitlement scopes, and verify accepts the emitted proof and projects VerifiedDeliveryBinding.
/// Arrange: concrete instance and valid Mint/Replacement inputs across BonehBoyenBls12_381Asset and BonehBoyenBls12_381Entitlement.
/// Act: run prove_mint and then verify on each emitted proof.
/// Assert: prove_mint returns OutputEmission receipts and SchnorrG2DirectMint; verify returns VerifiedDeliveryOutput with matching purpose and credential_form.
#[test]
fn prove_mint_and_verify_round_trip_across_mint_and_replacement_scopes() {
    // Arrange
    let concrete = default_concrete();
    let cases = [
        (
            DeliveryPurpose::Mint,
            CredentialForm::BonehBoyenBls12_381Asset,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            21_u64,
        ),
        (
            DeliveryPurpose::Replacement,
            CredentialForm::BonehBoyenBls12_381Entitlement,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
            22_u64,
        ),
    ];

    for (purpose, credential_form, expected_stmt_form, seed) in cases {
        let input = sample_mint_input(purpose, credential_form, seed);
        let parameter_set = input.parameter_set.clone();
        let statement = input.statement.clone();
        let addressing_forms = input.addressing_forms;
        let prove_params = ProveMintParams {
            plan_params: DeliveryProofStagePlanParams {
                operation: DeliveryProofOperationKind::ProveMint,
                purpose,
                verifier_form: VerifierForm::SchnorrG2Direct,
                credential_form,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
        };
        let verify_params = VerifyDeliveryParams {
            plan_params: DeliveryProofStagePlanParams {
                operation: DeliveryProofOperationKind::Verify,
                ..prove_params.plan_params
            },
        };

        // Act
        let mint_out = poll_ready(concrete.prove_mint(
            prove_params,
            ProveMintPayload {
                context: default_exec_context(20),
                input,
            },
        ))
        .expect("valid prove_mint succeeds");
        let verify_out = poll_ready(concrete.verify(
            verify_params,
            VerifyDeliveryPayload {
                context: default_exec_context(21),
                input: VerifyDeliveryInput {
                    parameter_set,
                    statement,
                    addressing_forms,
                    proof: mint_out.proof.clone(),
                },
            },
        ))
        .expect("emitted mint proof verifies cleanly");

        // Assert
        assert_eq!(mint_out.statement_form, expected_stmt_form);
        assert_eq!(mint_out.credential_form, credential_form);
        assert_eq!(
            mint_out.witness_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            mint_out.wrap_coins_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            mint_out.proof.form_descriptor(),
            DeliveryProofFormDescriptor::SchnorrG2DirectMint
        );
        assert_eq!(verify_out.statement_form, expected_stmt_form);
        assert_eq!(
            verify_out.proof_form,
            DeliveryProofFormDescriptor::SchnorrG2DirectMint
        );
        assert_eq!(verify_out.binding.purpose, purpose);
        assert_eq!(verify_out.binding.credential_form, credential_form);
    }
} // prove_mint_and_verify_round_trip_across_mint_and_replacement_scopes
