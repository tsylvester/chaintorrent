//! Reusable `kem-port` `call_kem`, `run_kem_producer_contract`, and `run_kem_consumer_contract` tests for [`super::C12MpCat5Kem`].

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use kem_port::call::{
    KemCallDepsOverrides, KemCallParamsOverrides, KemCallPayloadOverrides,
    KemConsumerContractDepsOverrides, KemConsumerContractParamsOverrides,
    KemConsumerContractPayloadOverrides, KemInvocationEnvelope, KemMemberMap, KemPortMember,
    KemProducerContractDepsOverrides, KemProducerContractParamsOverrides,
    KemProducerContractPayloadOverrides, build_kem_call_deps, build_kem_call_params,
    build_kem_call_payload, build_kem_consumer_contract_deps, build_kem_consumer_contract_params,
    build_kem_consumer_contract_payload, build_kem_producer_contract_deps,
    build_kem_producer_contract_params, build_kem_producer_contract_payload, call_kem,
    run_kem_consumer_contract, run_kem_producer_contract,
};
use kem_port::declaration::{
    KemIdentifier, KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use kem_port::error::KemError;
use kem_port::port::{
    IKemPort, KemPortInput, KemPortOutput, KemPublisherSetupSeedOverrides, KemSetupInputOverrides,
    KemSetupParamsOverrides, KemSetupPayloadOverrides, KemSetupSeedSource,
    build_kem_publisher_setup_seed, build_kem_setup_input, build_kem_setup_params,
    build_kem_setup_payload,
};
use protocol_products::credential_forms::IdentityScope;

use super::test::{
    WiredHashingCollaborator, WiredKdfCollaborator, poll_ready, real_hashing_deps, real_kdf_deps,
};
use super::{C12MpCat5KemConstructorParamsOverrides, build_c12_mp_cat5_kem};

/// Covers: CD-08, CR-08@v3, E93, R01, R09, BRANCH-SETUP-SUCCESS@v3, BRANCH-ISSUE-SUCCESS-COMMITTED@v2, BRANCH-REISSUE-SUCCESS-COMMITTED@v2, BRANCH-ENCAPSULATE-SUCCESS@v2, BRANCH-DECAPSULATE-SUCCESS@v2
/// Contract: C12MpCat5Kem passes the reusable kem-port run_kem_producer_contract runner over real CtMerkle, Kmac256, and EntropyPortSubstitute collaborators.
/// Arrange: Arc<dyn IKemPort> wrapping a real SubgaussianFo C12MpCat5Kem and KemProducerContractParams with cases_per_scope = 1.
/// Act: execute run_kem_producer_contract via poll_ready.
/// Assert: resolves to Ok with identifier == KemIdentifier::C12MpCat5 and executed_cases == 1.
#[test]
fn concrete_passes_kem_port_producer_contract_runner() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let declaration = kem.kem_declaration().clone();
    let member: KemPortMember = Arc::new(kem);

    // Act
    let outcome_result = poll_ready(pin!(run_kem_producer_contract(
        &build_kem_producer_contract_deps(KemProducerContractDepsOverrides {
            member: Some(member),
        }),
        build_kem_producer_contract_params(KemProducerContractParamsOverrides {
            declaration: Some(declaration),
            cases_per_scope: Some(1),
            deterministic_seed: Some(0xC125_0001_u64),
        }),
        build_kem_producer_contract_payload(KemProducerContractPayloadOverrides::default()),
    )));

    // Assert
    assert!(
        outcome_result.is_ok(),
        "C12MpCat5Kem must pass run_kem_producer_contract: {outcome_result:?}"
    );
    if let Ok(outcome) = outcome_result {
        assert_eq!(outcome.identifier, KemIdentifier::C12MpCat5);
        assert_eq!(outcome.replayed_regressions, 0);
        assert_eq!(outcome.executed_cases, 1);
    }
} // concrete_passes_kem_port_producer_contract_runner

/// Covers: CD-08, CR-08@v3, E93, BRANCH-SETUP-PRE-DECODE-RECEIPT-REFUSAL@v3, BRANCH-SETUP-SUCCESS@v3
/// Contract: C12MpCat5Kem executes valid Asset Setup through call_kem dispatch and refuses Entitlement Setup pre-decode with whole-error ReceiptFormRefusal.
/// Arrange: real C12MpCat5Kem registered in KemCallDeps under KemIdentifier::C12MpCat5, a PublisherDerived seed, one valid Asset Setup through call_kem, and one invalid Entitlement Setup directly on C12MpCat5Kem::setup.
/// Act: invoke call_kem on the valid Asset payload and IKemPort::setup on the invalid Entitlement payload.
/// Assert: Asset Setup succeeds via call_kem and Entitlement Setup equals whole KemError::from_receipt_form_refusal.
#[test]
fn call_kem_dispatch_executes_asset_setup_and_refuses_entitlement_scope() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let mut members: KemMemberMap = BTreeMap::new();
    let member: KemPortMember = Arc::new(kem.clone());
    members.insert(KemIdentifier::C12MpCat5, member);
    let deps = build_kem_call_deps(KemCallDepsOverrides {
        members: Some(members),
    });
    let seed_bytes = [0xA5_u8; 64];
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: seed_bytes.len(),
        }),
        secret_bytes: Some(seed_bytes.to_vec()),
    });
    let err_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: seed_bytes.len(),
        }),
        secret_bytes: Some(seed_bytes.to_vec()),
    });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let ok_res = poll_ready(pin!(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides::default()),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: Some(key),
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Setup(
                build_kem_setup_input(KemSetupInputOverrides {
                    seed_source: Some(KemSetupSeedSource::PublisherDerived(
                        build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides {
                            asset_derivation_seed: Some(seed),
                        }),
                    )),
                }),
            ))),
        }),
    )));
    let err_res = poll_ready(pin!(kem.setup(
        build_kem_setup_params(KemSetupParamsOverrides {
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Setup),
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(None),
            })),
        }),
        build_kem_setup_payload(KemSetupPayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_setup_input(KemSetupInputOverrides {
                seed_source: Some(KemSetupSeedSource::PublisherDerived(
                    build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides {
                        asset_derivation_seed: Some(err_seed),
                    }),
                )),
            })),
        }),
    )));

    // Assert
    assert!(matches!(ok_res, Ok(KemPortOutput::Setup(_))));
    assert_eq!(
        err_res,
        Err(KemError::from_receipt_form_refusal(
            KemOperation::Setup,
            None,
            None,
        ))
    );
} // call_kem_dispatch_executes_asset_setup_and_refuses_entitlement_scope

/// Covers: CD-08, CR-08@v3, E93, BRANCH-SETUP-PRE-DECODE-RECEIPT-REFUSAL@v3, BRANCH-ISSUE-PRE-DECODE-RECEIPT-REFUSAL@v2, BRANCH-REISSUE-PRE-DECODE-SCOPE-GRANT-OR-SLOT-REFUSAL@v2, BRANCH-ENCAPSULATE-PRE-DECODE-RECEIPT-REFUSAL@v2, BRANCH-DECAPSULATE-PRE-DECODE-RECEIPT-REFUSAL@v2
/// Contract: C12MpCat5Kem is verified against the reusable kem-port run_kem_consumer_contract runner.
/// Arrange: Arc<dyn IKemPort> wrapping a real SubgaussianFo C12MpCat5Kem and KemConsumerContractParams with cases_per_check = 1.
/// Act: execute run_kem_consumer_contract via poll_ready.
/// Assert: resolves to Ok with identifier == KemIdentifier::C12MpCat5 and executed_cases == 5.
#[test]
fn concrete_passes_kem_port_consumer_contract_runner() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let declaration = kem.kem_declaration().clone();
    let member: KemPortMember = Arc::new(kem);

    // Act
    let outcome_result = poll_ready(pin!(run_kem_consumer_contract(
        &build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides {
            member: Some(member),
        }),
        build_kem_consumer_contract_params(KemConsumerContractParamsOverrides {
            declaration: Some(declaration),
            cases_per_check: Some(1),
            deterministic_seed: Some(0xC125_0002_u64),
        }),
        build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides::default()),
    )));

    // Assert
    assert!(
        outcome_result.is_ok(),
        "C12MpCat5Kem must pass run_kem_consumer_contract: {outcome_result:?}"
    );
    if let Ok(outcome) = outcome_result {
        assert_eq!(outcome.identifier, KemIdentifier::C12MpCat5);
        assert_eq!(outcome.replayed_regressions, 0);
        assert_eq!(outcome.executed_cases, 5);
    }
} // concrete_passes_kem_port_consumer_contract_runner
