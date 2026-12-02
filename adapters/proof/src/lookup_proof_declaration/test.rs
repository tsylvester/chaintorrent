use envelope::EnvelopeAlgebra;
use pairing::VerifierGroupArithmetic;

use super::interface::{
    LookupProofDeclarationDeps, LookupProofDeclarationErrorReturn, LookupProofDeclarationFn,
    LookupProofDeclarationParams, LookupProofDeclarationPayload, LookupProofDeclarationReturn,
    LookupProofDeclarationSuccessReturn,
};
use super::lookup_proof_declaration;
use super::mock::{
    LookupProofDeclarationDepsOverrides, LookupProofDeclarationParamsOverrides,
    LookupProofDeclarationPayloadOverrides, LookupProofDeclarationSuccessReturnOverrides,
    build_lookup_proof_declaration_deps, build_lookup_proof_declaration_params,
    build_lookup_proof_declaration_payload, build_lookup_proof_declaration_success_return,
};
use crate::factory::provides::{
    DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete,
    DeliveryProofDeclaration, MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION,
    MockIDeliveryProofAdapterFailureMode,
};
use crate::schnorr_fs::provides::SCHNORR_FS_CHALLENGE_TAG;
use crate::schnorr_fs::provides::{SCHNORR_FS_DELIVERY_PROOF_DECLARATION, SCHNORR_FS_WEIGHT_TAG};

/// Contract: every identifier in `DELIVERY_PROOF_CONCRETES` → `Ok` whose declaration's
///   `concrete` equals that identifier and whose fields are that member's declaration.
/// Arrange: the params builder for each member of `DELIVERY_PROOF_CONCRETES` in turn;
///   no adapter is constructed.
/// Act:     `lookup_proof_declaration` with the fieldless deps and payload.
/// Assert:  the result is `Ok`; `declaration.concrete` equals the input; for SchnorrFS,
///   `algebras` is `[EnvelopeAlgebra::PairingElGamal]`, `verifier_forms` is
///   `[VerifierGroupArithmetic::BothGroups, VerifierGroupArithmetic::FirstGroupOnly]`,
///   `statement_versions` is `[DELIVERY_STATEMENT_VERSION_ONE]`, the tags equal
///   `SCHNORR_FS_CHALLENGE_TAG` and `SCHNORR_FS_WEIGHT_TAG`, and `adapter_version` and
///   `interface_version` are `1`.
#[test]
fn each_declared_real_member_is_looked_up_to_the_declaration_it_owns() {
    // Arrange
    let subject: LookupProofDeclarationFn = lookup_proof_declaration;
    let _parameter_free_declaration: DeliveryProofDeclaration =
        SCHNORR_FS_DELIVERY_PROOF_DECLARATION;
    let expected = build_lookup_proof_declaration_success_return(
        LookupProofDeclarationSuccessReturnOverrides {
            declaration: Some(DeliveryProofDeclaration {
                concrete: DeliveryProofConcrete::SchnorrFs,
                algebras: &[EnvelopeAlgebra::PairingElGamal],
                verifier_forms: &[
                    VerifierGroupArithmetic::BothGroups,
                    VerifierGroupArithmetic::FirstGroupOnly,
                ],
                statement_versions: &[DELIVERY_STATEMENT_VERSION_ONE],
                challenge_tag: SCHNORR_FS_CHALLENGE_TAG,
                weight_tag: SCHNORR_FS_WEIGHT_TAG,
                adapter_version: 1,
                interface_version: 1,
            }),
        },
    );

    for identifier in DELIVERY_PROOF_CONCRETES {
        let deps: LookupProofDeclarationDeps =
            build_lookup_proof_declaration_deps(LookupProofDeclarationDepsOverrides);
        let params: LookupProofDeclarationParams =
            build_lookup_proof_declaration_params(LookupProofDeclarationParamsOverrides {
                identifier: Some(*identifier),
            });
        let payload: LookupProofDeclarationPayload =
            build_lookup_proof_declaration_payload(LookupProofDeclarationPayloadOverrides);

        // Act
        let result: LookupProofDeclarationReturn = subject(&deps, params, payload);

        // Assert
        let error: Option<&LookupProofDeclarationErrorReturn> = result.as_ref().err();
        assert!(error.is_none());
        let LookupProofDeclarationSuccessReturn { declaration } =
            result.expect("every declared real member has a declaration");
        assert_eq!(declaration.concrete, *identifier);
        assert_eq!(declaration.algebras, expected.declaration.algebras);
        assert_eq!(
            declaration.verifier_forms,
            expected.declaration.verifier_forms
        );
        assert_eq!(
            declaration.statement_versions,
            expected.declaration.statement_versions
        );
        assert_eq!(
            declaration.challenge_tag,
            expected.declaration.challenge_tag
        );
        assert_eq!(declaration.weight_tag, expected.declaration.weight_tag);
        assert_eq!(
            declaration.adapter_version,
            expected.declaration.adapter_version
        );
        assert_eq!(
            declaration.interface_version,
            expected.declaration.interface_version
        );
    }
}
// each_declared_real_member_is_looked_up_to_the_declaration_it_owns

/// Contract: each mock failure mode → `Ok` whose declaration carries that mode in
///   `concrete` and every other field of `MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION`.
/// Arrange: the params builder overridden with
///   `DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure)`, then with
///   `NonceDrawRefused`.
/// Act:     `lookup_proof_declaration` for each mode.
/// Assert:  `declaration.concrete` equals the selected mode; `algebras`, `verifier_forms`,
///   `statement_versions`, `challenge_tag`, `weight_tag`, `adapter_version`, and
///   `interface_version` equal the independent mock declaration's fields, so a result that
///   always carries `NoFailure` fails the second case.
#[test]
fn the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns() {
    // Arrange
    let subject: LookupProofDeclarationFn = lookup_proof_declaration;
    let failure_modes = [
        MockIDeliveryProofAdapterFailureMode::NoFailure,
        MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
    ];

    for failure_mode in failure_modes {
        let deps: LookupProofDeclarationDeps =
            build_lookup_proof_declaration_deps(LookupProofDeclarationDepsOverrides);
        let params: LookupProofDeclarationParams =
            build_lookup_proof_declaration_params(LookupProofDeclarationParamsOverrides {
                identifier: Some(DeliveryProofConcrete::Mock(failure_mode)),
            });
        let payload: LookupProofDeclarationPayload =
            build_lookup_proof_declaration_payload(LookupProofDeclarationPayloadOverrides);

        // Act
        let result: LookupProofDeclarationReturn = subject(&deps, params, payload);

        // Assert
        let error: Option<&LookupProofDeclarationErrorReturn> = result.as_ref().err();
        assert!(error.is_none());
        let LookupProofDeclarationSuccessReturn { declaration } =
            result.expect("every mock failure mode has a declaration");
        assert_eq!(
            declaration.concrete,
            DeliveryProofConcrete::Mock(failure_mode)
        );
        assert_eq!(
            declaration.algebras,
            MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION.algebras
        );
        assert_eq!(
            declaration.verifier_forms,
            MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION.verifier_forms
        );
        assert_eq!(
            declaration.statement_versions,
            MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION.statement_versions
        );
        assert_eq!(
            declaration.challenge_tag,
            MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION.challenge_tag
        );
        assert_eq!(
            declaration.weight_tag,
            MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION.weight_tag
        );
        assert_eq!(
            declaration.adapter_version,
            MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION.adapter_version
        );
        assert_eq!(
            declaration.interface_version,
            MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION.interface_version
        );
    }
}
// the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns
