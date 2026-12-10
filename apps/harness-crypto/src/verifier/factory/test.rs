#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::sync::atomic::{AtomicUsize, Ordering};

use chain::{ChainValueIdentifier, IChainAdapter, IEntitlementStateAdapter};
use chain_forms::ChainFormsIdentifier;
use encoding::{CanonicalFieldValue, EncodingIdentifier};
use envelope::{KeyAgreementDeclarationOverrides, build_key_agreement_declaration};
use pairing::{IPairingArithmetic, IPairingReference, VerifierGroupArithmetic};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryStatementVersionIdentifier, IDeliveryProofAdapter,
};

use super::super::admit_verifier_composition::provides::{
    AdmitVerifierCompositionDeps, AdmitVerifierCompositionDepsOverrides,
    AdmitVerifierCompositionErrorReturn, AdmitVerifierCompositionFn,
    AdmitVerifierCompositionParams, AdmitVerifierCompositionPayload,
    AdmitVerifierCompositionReturn, ChainValueIdentifierDisagreementOverrides,
    build_admit_verifier_composition_deps, build_chain_value_identifier_disagreement,
};
use super::super::evm::provides::EVM_VERIFIER_DECLARATION;
use super::super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationFn, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, LookupVerifierDeclarationReturn,
    LookupVerifierDeclarationSuccessReturn, mock_lookup_verifier_declaration,
};
use super::create_verifier;
use super::interface::{
    ConsumeCreateVerifierCaseParams, ConsumeCreateVerifierCasePayload, CreateVerifierErrorReturn,
    CreateVerifierParams, CreateVerifierReturn, CreateVerifierSuccessReturn,
    ICreateVerifierCaseConsumer, MockIVerifierAdapterFailureMode, VERIFIER_CONCRETES,
    VerifierConcrete, VerifierConcreteKind, VerifierConcreteKindTryNewErrorReturn,
    VerifierDeclaration,
};
use super::mock::{
    CreateVerifierDepsOverrides, CreateVerifierParamsOverrides,
    MOCK_I_VERIFIER_ADAPTER_DECLARATION, MockIVerifierConsumer,
    VerifierConcreteKindConstructorParamsOverrides, VerifierDeclarationOverrides,
    build_create_verifier_case_deps, build_create_verifier_case_params,
    build_create_verifier_case_payload, build_create_verifier_deps, build_create_verifier_params,
    build_create_verifier_payload, build_verifier_concrete,
    build_verifier_concrete_kind_constructor_params, build_verifier_declaration,
    invalidate_verifier_concrete_kind_constructor_params, run_create_verifier_case,
};
use crate::generate::provides::{
    ContractSuiteIdentifier, GenerateDeclarationOverrides, build_generate_declaration,
};

/// Contract: `VERIFIER_CONCRETES` holds every real member and nothing else.
/// Arrange: the constant.
/// Act:     read it.
/// Assert:  it equals `&[VerifierConcreteKind::Evm]` by `assert_eq!`, the
///   mock member absent.
#[test]
fn verifier_concretes_is_exactly_the_real_declared_set() {
    // Arrange
    let concretes = VERIFIER_CONCRETES;

    // Act
    let actual = concretes;

    // Assert
    assert_eq!(actual, &[VerifierConcreteKind::Evm]);
    // verifier_concretes_is_exactly_the_real_declared_set
}

/// Contract: each member's `name()` is its own canonical spelling.
/// Arrange: `VerifierConcreteKind::Evm` and `VerifierConcreteKind::Mock`.
/// Act:     `name()`.
/// Assert:  `evm` and `mock`, distinct, each as an independent literal.
#[test]
fn verifier_concrete_kind_names_each_member_with_its_own_spelling() {
    // Arrange
    let evm = VerifierConcreteKind::Evm;
    let mock = VerifierConcreteKind::Mock;

    // Act
    let evm_name = evm.name();
    let mock_name = mock.name();

    // Assert
    assert_eq!(evm_name, "evm");
    assert_eq!(mock_name, "mock");
    assert_ne!(evm_name, mock_name);
    // verifier_concrete_kind_names_each_member_with_its_own_spelling
}

/// Contract: the member text `evm` → `Ok(VerifierConcreteKind::Evm)`.
/// Arrange: `build_verifier_concrete_kind_constructor_params` at its defaults.
/// Act:     `VerifierConcreteKind::try_new`.
/// Assert:  `Ok` holding `Evm` by `assert_eq!`.
#[test]
fn verifier_concrete_kind_try_new_admits_a_member_text() {
    // Arrange
    let params = build_verifier_concrete_kind_constructor_params(Default::default());

    // Act
    let result = VerifierConcreteKind::try_new(params);

    // Assert
    assert_eq!(result, Ok(VerifierConcreteKind::Evm));
    // verifier_concrete_kind_try_new_admits_a_member_text
}

/// Contract: `mock` and an unknown text each → `Err(Unknown { text })`,
///   `mock` no real member's name.
/// Arrange: params with `text` `mock` and with an unknown text through the
///   invalidator.
/// Act:     `try_new`.
/// Assert:  each `Err` equals `VerifierConcreteKindTryNewErrorReturn::Unknown
///   { text }` over the supplied text by `assert_eq!`.
#[test]
fn verifier_concrete_kind_try_new_refuses_text_no_member_spells() {
    // Arrange
    let mock_params = build_verifier_concrete_kind_constructor_params(
        VerifierConcreteKindConstructorParamsOverrides {
            text: Some("mock".to_string()),
        },
    );
    let unknown_params = invalidate_verifier_concrete_kind_constructor_params(
        build_verifier_concrete_kind_constructor_params(Default::default()),
        Default::default(),
    );

    // Act
    let mock_result = VerifierConcreteKind::try_new(mock_params);
    let unknown_result = VerifierConcreteKind::try_new(unknown_params);

    // Assert
    assert_eq!(
        mock_result,
        Err(VerifierConcreteKindTryNewErrorReturn::Unknown {
            text: "mock".to_string(),
        })
    );
    assert_eq!(
        unknown_result,
        Err(VerifierConcreteKindTryNewErrorReturn::Unknown {
            text: "unknown".to_string(),
        })
    );
    // verifier_concrete_kind_try_new_refuses_text_no_member_spells
}

/// Contract: `Evm` → fieldless `VerifierConcrete::Evm`.
/// Arrange: `build_verifier_concrete(VerifierConcreteKind::Evm,
///   Default::default())`.
/// Act:     the builder.
/// Assert:  the result equals `VerifierConcrete::Evm` by `assert_eq!`.
#[test]
fn build_verifier_concrete_returns_the_fieldless_evm_selection() {
    // Arrange
    let kind = VerifierConcreteKind::Evm;

    // Act
    let selection = build_verifier_concrete(kind, Default::default());

    // Assert
    assert_eq!(selection, VerifierConcrete::Evm);
    // build_verifier_concrete_returns_the_fieldless_evm_selection
}

/// Contract: `Mock` → `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode
///   ::NoFailure)`.
/// Arrange: `build_verifier_concrete(VerifierConcreteKind::Mock,
///   Default::default())`.
/// Act:     the builder.
/// Assert:  the result equals `VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::NoFailure)` by `assert_eq!`.
#[test]
fn build_verifier_concrete_returns_the_mock_selection_under_no_failure() {
    // Arrange
    let kind = VerifierConcreteKind::Mock;

    // Act
    let selection = build_verifier_concrete(kind, Default::default());

    // Assert
    assert_eq!(
        selection,
        VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)
    );
    // build_verifier_concrete_returns_the_mock_selection_under_no_failure
}

/// Contract: `EVM_VERIFIER_DECLARATION` carries the corrected typed values
///   with no `name`.
/// Arrange: the constant.
/// Act:     read its fields.
/// Assert:  `identifier` `VerifierConcreteKind::Evm`, `verifier_forms`
///   `FirstGroupOnly` then `BothGroups`, `statement_versions`
///   `DeliveryStatementVersionIdentifier::V1`, `adapter_version` `1`,
///   `interface_version` `1`, `chain_forms_identifier`
///   `ChainFormsIdentifier::EvmV1`, `chain_value_identifier`
///   `ChainValueIdentifier::Base`, `encoding_identifier`
///   `EncodingIdentifier::EthereumAbiV1`, `contract_suite`
///   `ContractSuiteIdentifier::Evm`, and `settings` `&[]`, each an
///   independent literal.
#[test]
fn the_evm_declaration_owns_its_typed_identifier_and_provided_values() {
    // Arrange
    let declaration = EVM_VERIFIER_DECLARATION;

    // Act
    let actual = declaration;

    // Assert
    assert_eq!(actual.identifier, VerifierConcreteKind::Evm);
    assert_eq!(
        actual.verifier_forms,
        &[
            VerifierGroupArithmetic::FirstGroupOnly,
            VerifierGroupArithmetic::BothGroups,
        ]
    );
    assert_eq!(
        actual.statement_versions,
        &[DeliveryStatementVersionIdentifier::V1]
    );
    assert_eq!(actual.adapter_version, 1);
    assert_eq!(actual.interface_version, 1);
    assert_eq!(actual.chain_forms_identifier, ChainFormsIdentifier::EvmV1);
    assert_eq!(actual.chain_value_identifier, ChainValueIdentifier::Base);
    assert_eq!(
        actual.encoding_identifier,
        EncodingIdentifier::EthereumAbiV1
    );
    assert_eq!(actual.contract_suite, ContractSuiteIdentifier::Evm);
    let expected_settings: &[()] = &[];
    assert_eq!(actual.settings, expected_settings);
    // the_evm_declaration_owns_its_typed_identifier_and_provided_values
}

/// Contract: `MOCK_I_VERIFIER_ADAPTER_DECLARATION` carries the real provided
///   values under `identifier` `VerifierConcreteKind::Mock` with no `name`
///   and no mock-only value.
/// Arrange: the constant.
/// Act:     read its fields.
/// Assert:  `chain_value_identifier` `ChainValueIdentifier::Base`,
///   `encoding_identifier` `EncodingIdentifier::EthereumAbiV1`,
///   `statement_versions` `DeliveryStatementVersionIdentifier::V1`,
///   `contract_suite` `ContractSuiteIdentifier::Evm`,
///   `chain_forms_identifier` `ChainFormsIdentifier::EvmV1`, and `settings`
///   `&[]`, each an independent literal.
#[test]
fn the_mock_declaration_carries_real_provided_values_and_no_duplicate_name() {
    // Arrange
    let declaration = MOCK_I_VERIFIER_ADAPTER_DECLARATION;

    // Act
    let actual = declaration;

    // Assert
    assert_eq!(actual.identifier, VerifierConcreteKind::Mock);
    assert_eq!(actual.chain_value_identifier, ChainValueIdentifier::Base);
    assert_eq!(
        actual.encoding_identifier,
        EncodingIdentifier::EthereumAbiV1
    );
    assert_eq!(
        actual.statement_versions,
        &[DeliveryStatementVersionIdentifier::V1]
    );
    assert_eq!(actual.contract_suite, ContractSuiteIdentifier::Evm);
    assert_eq!(actual.chain_forms_identifier, ChainFormsIdentifier::EvmV1);
    let expected_settings: &[()] = &[];
    assert_eq!(actual.settings, expected_settings);
    // the_mock_declaration_carries_real_provided_values_and_no_duplicate_name
}

/// Contract: admitted, `Mock(failure_mode)` arm: the composition admitted
///   and the declaration the direct lookup returns listing the params'
///   version → the consumer is called once with the constructed mock
///   concrete and that declaration, and `Ok(CreateVerifierSuccessReturn
///   { output })` holds the consumer's output.
/// Arrange: `build_create_verifier_params(Default::default())`, the mock
///   selection under `NoFailure` at `DELIVERY_STATEMENT_VERSION_ONE`, and
///   the direct lookup overridden by a production-typed function returning
///   a declaration with `identifier` `VerifierConcreteKind::Mock` and
///   `adapter_version` `17`.
/// Act:     `create_verifier`, the single call inside the block's case
///   consumer, run once by `run_create_verifier_case`.
/// Assert:  `result` is `Ok(CreateVerifierSuccessReturn { output })` and
///   `output` equals that exact declaration by `assert_eq!`.
/// Collaborators: the pairing's, hash-to-scalar's, encoding's,
///   chain-forms', chain's, delivery-proof's, and random-source's mock
///   concretes in their default modes through their factories; the
///   composition admission at its mock default; `MockIVerifierConsumer`
///   in the deps.
#[test]
fn create_verifier_hands_the_consumer_the_concrete_the_selection_names() {
    // Arrange
    fn lookup_mock_declaration(
        _deps: &LookupVerifierDeclarationDeps,
        _params: LookupVerifierDeclarationParams,
        _payload: LookupVerifierDeclarationPayload,
    ) -> LookupVerifierDeclarationReturn {
        let _: LookupVerifierDeclarationFn = lookup_mock_declaration;
        Ok(LookupVerifierDeclarationSuccessReturn {
            declaration: build_verifier_declaration(VerifierDeclarationOverrides {
                identifier: Some(VerifierConcreteKind::Mock),
                adapter_version: Some(17),
                ..Default::default()
            }),
        })
    }

    let expected = build_verifier_declaration(VerifierDeclarationOverrides {
        identifier: Some(VerifierConcreteKind::Mock),
        adapter_version: Some(17),
        ..Default::default()
    });
    let params = build_create_verifier_params(CreateVerifierParamsOverrides {
        concrete: Some(VerifierConcrete::Mock(
            MockIVerifierAdapterFailureMode::NoFailure,
        )),
        verifier_address: Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
    });
    let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
    let generate = build_generate_declaration(GenerateDeclarationOverrides::default());

    struct CaseConsumer<'a> {
        params: &'a CreateVerifierParams,
    }

    impl ICreateVerifierCaseConsumer for CaseConsumer<'_> {
        type Output = CreateVerifierReturn<VerifierDeclaration>;

        fn consume_create_verifier_case<P, C, D>(
            &self,
            _params: ConsumeCreateVerifierCaseParams,
            payload: ConsumeCreateVerifierCasePayload<'_, P, C, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        {
            // Act
            create_verifier(
                &build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    payload.chain_forms_declaration,
                    payload.chain_declaration,
                    payload.pairing_declaration,
                    payload.encoder,
                    payload.generate,
                    MockIVerifierConsumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: None,
                        admit_verifier_composition_deps: None,
                        lookup_verifier_declaration: Some(lookup_mock_declaration),
                    },
                ),
                self.params.clone(),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let created = run_create_verifier_case(
        &build_create_verifier_case_deps(CaseConsumer { params: &params }, Default::default()),
        build_create_verifier_case_params(Default::default()),
        build_create_verifier_case_payload(&envelope, &generate, Default::default()),
    );

    // Assert
    let Ok(success) = created else {
        panic!("the case runner admits each family's default selection")
    };
    let Ok(CreateVerifierSuccessReturn { output }) = success.output else {
        panic!("the admitted composition and declared version construct the mock concrete")
    };
    assert_eq!(output, expected);
    // create_verifier_hands_the_consumer_the_concrete_the_selection_names
}

/// Contract: statement version: the declaration the direct lookup returns
///   does not list the params' version → `Err(CreateVerifierErrorReturn
///   ::UnsupportedStatementVersion { version })`, nothing constructed.
/// Arrange: `build_create_verifier_params(Default::default())` and the
///   direct lookup overridden by a production-typed function returning the
///   selected member's declaration with `statement_versions` empty.
/// Act:     `create_verifier`, the single call inside the block's case
///   consumer, run once by `run_create_verifier_case`.
/// Assert:  `matches!(result, Err(CreateVerifierErrorReturn::
///   UnsupportedStatementVersion { version:
///   DeliveryStatementVersionIdentifier::V1 }))`, the pattern naming every
///   field because `CreateVerifierErrorReturn` omits `PartialEq`.
/// Collaborators: as
///   `create_verifier_hands_the_consumer_the_concrete_the_selection_names`;
///   the refusal is decided from the declaration the direct lookup returns,
///   after the composition admission and before any construction.
#[test]
fn create_verifier_refuses_a_statement_version_the_declaration_does_not_list() {
    // Arrange
    fn lookup_without_versions(
        _deps: &LookupVerifierDeclarationDeps,
        _params: LookupVerifierDeclarationParams,
        _payload: LookupVerifierDeclarationPayload,
    ) -> LookupVerifierDeclarationReturn {
        let _: LookupVerifierDeclarationFn = lookup_without_versions;
        Ok(LookupVerifierDeclarationSuccessReturn {
            declaration: build_verifier_declaration(VerifierDeclarationOverrides {
                identifier: Some(VerifierConcreteKind::Mock),
                statement_versions: Some(&[]),
                ..Default::default()
            }),
        })
    }

    let params = build_create_verifier_params(Default::default());
    let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
    let generate = build_generate_declaration(GenerateDeclarationOverrides::default());

    struct CaseConsumer<'a> {
        params: &'a CreateVerifierParams,
    }

    impl ICreateVerifierCaseConsumer for CaseConsumer<'_> {
        type Output = CreateVerifierReturn<VerifierDeclaration>;

        fn consume_create_verifier_case<P, C, D>(
            &self,
            _params: ConsumeCreateVerifierCaseParams,
            payload: ConsumeCreateVerifierCasePayload<'_, P, C, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        {
            // Act
            create_verifier(
                &build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    payload.chain_forms_declaration,
                    payload.chain_declaration,
                    payload.pairing_declaration,
                    payload.encoder,
                    payload.generate,
                    MockIVerifierConsumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: None,
                        admit_verifier_composition_deps: None,
                        lookup_verifier_declaration: Some(lookup_without_versions),
                    },
                ),
                self.params.clone(),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let created = run_create_verifier_case(
        &build_create_verifier_case_deps(CaseConsumer { params: &params }, Default::default()),
        build_create_verifier_case_params(Default::default()),
        build_create_verifier_case_payload(&envelope, &generate, Default::default()),
    );

    // Assert
    let Ok(success) = created else {
        panic!("the case runner admits each family's default selection")
    };
    assert!(matches!(
        success.output,
        Err(CreateVerifierErrorReturn::UnsupportedStatementVersion {
            version: DeliveryStatementVersionIdentifier::V1,
        })
    ));
    // create_verifier_refuses_a_statement_version_the_declaration_does_not_list
}

/// Contract: incompatible composition: the admission's `Err` →
///   `Err(CreateVerifierErrorReturn::Composition(error))`, `error` carried
///   whole, with the direct lookup, the constructor, and the consumer never
///   called.
/// Arrange: `build_create_verifier_deps` with `admit_verifier_composition`
///   the block's production-typed refusing function and both lookup handles
///   production-typed call-counting spies.
/// Act:     `create_verifier`, the single call inside the block's case
///   consumer, run once by `run_create_verifier_case`.
/// Assert:  the result destructures only the outer variant, the complete
///   inner error equals the independently built
///   `AdmitVerifierCompositionErrorReturn` by `assert_eq!` with no
///   disagreement field elided, and each spy's count is zero.
/// Collaborators: as
///   `create_verifier_hands_the_consumer_the_concrete_the_selection_names`,
///   with the composition admission overridden to the block's refusing
///   handle; the refusal is returned before the version is read and before
///   any construction.
#[test]
fn create_verifier_carries_the_composition_refusal_unchanged() {
    // Arrange
    static LOOKUP_CALLS: AtomicUsize = AtomicUsize::new(0);

    fn lookup_spy(
        deps: &LookupVerifierDeclarationDeps,
        params: LookupVerifierDeclarationParams,
        payload: LookupVerifierDeclarationPayload,
    ) -> LookupVerifierDeclarationReturn {
        let _: LookupVerifierDeclarationFn = lookup_spy;
        LOOKUP_CALLS.fetch_add(1, Ordering::SeqCst);
        mock_lookup_verifier_declaration(deps, params, payload)
    }

    fn refuse_verifier_composition(
        _deps: &AdmitVerifierCompositionDeps,
        _params: AdmitVerifierCompositionParams,
        _payload: AdmitVerifierCompositionPayload<'_>,
    ) -> AdmitVerifierCompositionReturn {
        let _: AdmitVerifierCompositionFn = refuse_verifier_composition;
        Err(AdmitVerifierCompositionErrorReturn::Incompatible {
            chain_forms: None,
            chain_value: Some(build_chain_value_identifier_disagreement(
                ChainValueIdentifierDisagreementOverrides::default(),
            )),
            encoding: None,
            verifier_form: None,
            contract_suite: None,
        })
    }

    let expected = AdmitVerifierCompositionErrorReturn::Incompatible {
        chain_forms: None,
        chain_value: Some(build_chain_value_identifier_disagreement(
            ChainValueIdentifierDisagreementOverrides::default(),
        )),
        encoding: None,
        verifier_form: None,
        contract_suite: None,
    };
    let params = build_create_verifier_params(Default::default());
    let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
    let generate = build_generate_declaration(GenerateDeclarationOverrides::default());
    LOOKUP_CALLS.store(0, Ordering::SeqCst);

    struct CaseConsumer<'a> {
        params: &'a CreateVerifierParams,
    }

    impl ICreateVerifierCaseConsumer for CaseConsumer<'_> {
        type Output = CreateVerifierReturn<VerifierDeclaration>;

        fn consume_create_verifier_case<P, C, D>(
            &self,
            _params: ConsumeCreateVerifierCaseParams,
            payload: ConsumeCreateVerifierCasePayload<'_, P, C, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        {
            let composition_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_spy),
                });

            // Act
            create_verifier(
                &build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    payload.chain_forms_declaration,
                    payload.chain_declaration,
                    payload.pairing_declaration,
                    payload.encoder,
                    payload.generate,
                    MockIVerifierConsumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(refuse_verifier_composition),
                        admit_verifier_composition_deps: Some(&composition_deps),
                        lookup_verifier_declaration: Some(lookup_spy),
                    },
                ),
                self.params.clone(),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let created = run_create_verifier_case(
        &build_create_verifier_case_deps(CaseConsumer { params: &params }, Default::default()),
        build_create_verifier_case_params(Default::default()),
        build_create_verifier_case_payload(&envelope, &generate, Default::default()),
    );

    // Assert
    let Ok(success) = created else {
        panic!("the case runner admits each family's default selection")
    };
    let Err(CreateVerifierErrorReturn::Composition(error)) = success.output else {
        panic!("the refusing composition admission reaches the return unchanged")
    };
    assert_eq!(error, expected);
    assert_eq!(LOOKUP_CALLS.load(Ordering::SeqCst), 0);
    // create_verifier_carries_the_composition_refusal_unchanged
}
