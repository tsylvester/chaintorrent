//! Producer and consumer contract-runner tests executing `proof_port::call::run_delivery_proof_producer_contract` and `run_delivery_proof_consumer_contract` over [`super::SchnorrBls12_381ArkworksConcrete`] wired with `EntropyPortSubstitute` and all declared real inner concretes.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use chain_forms_port::call::{ChainFormsCallDepsOverrides, build_chain_forms_call_deps};
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::IChainFormsPort;
use concrete_chain_forms_evm::concrete::{
    EvmChainFormsConcreteConstructorParamsOverrides, build_evm_chain_forms_concrete,
};
use concrete_envelope_elgamal_bls12_381_arkworks::concrete::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use entropy_port::call::{EntropyCallDepsOverrides, build_entropy_call_deps};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
    build_entropy_port_substitute,
};
use envelope_port::call::{EnvelopeCallDeps, EnvelopeMemberMap};
use envelope_port::declaration::EnvelopeIdentifier;
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use kem_port::call::{KemCallDepsOverrides, build_kem_call_deps};
use proof_port::call::{
    DeliveryProofCallDeps, DeliveryProofConsumerContractDeps, DeliveryProofConsumerContractParams,
    DeliveryProofConsumerContractPayload, DeliveryProofProducerContractDeps,
    DeliveryProofProducerContractParams, DeliveryProofProducerContractPayload,
    DeliveryProofRegisteredMember, run_delivery_proof_consumer_contract,
    run_delivery_proof_producer_contract,
};
use proof_port::declaration::DeliveryProofIdentifier;

use crate::declaration::{
    SchnorrBls12_381ArkworksDeclarationOverrides, build_schnorr_bls12_381_arkworks_declaration,
};

use super::{
    SchnorrBls12_381ArkworksConcrete, SchnorrBls12_381ArkworksConcreteDeps,
    SchnorrBls12_381ArkworksConcreteParams, SchnorrBls12_381ArkworksValidSampleSource,
};

fn build_real_inner_concrete_call_deps(seed: u64) -> DeliveryProofCallDeps {
    let decl = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let entropy_sub: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            handle_scope: Some(decl.inner_selections().entropy_handle_scope()),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed }),
            ..EntropyPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let mut entropy_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    entropy_members.insert(EntropyIdentifier::Os, entropy_sub);
    let entropy_call_deps =
        build_entropy_call_deps(entropy_members, EntropyCallDepsOverrides::default());

    let ct_merkle = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let hashing_call_deps = HashingCallDeps {
        members: BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            HashingCallMember {
                declaration: ct_merkle.member_declaration().clone(),
                port: Arc::new(ct_merkle),
            },
        )]),
    };

    let evm_chain_forms =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let mut chain_members: BTreeMap<ChainFormsIdentifier, Arc<dyn IChainFormsPort>> =
        BTreeMap::new();
    chain_members.insert(ChainFormsIdentifier::Evm, Arc::new(evm_chain_forms));
    let chain_forms_call_deps =
        build_chain_forms_call_deps(chain_members, ChainFormsCallDepsOverrides::default());

    let kem_call_deps = build_kem_call_deps(KemCallDepsOverrides::default());

    let elgamal = build_elgamal_bls12_381_arkworks_concrete(
        entropy_call_deps.clone(),
        hashing_call_deps.clone(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let mut envelope_members: EnvelopeMemberMap = BTreeMap::new();
    envelope_members.insert(
        EnvelopeIdentifier::ElgamalBls12_381Arkworks,
        Arc::new(elgamal),
    );
    let envelope_call_deps = EnvelopeCallDeps {
        members: envelope_members,
    };

    let concrete_deps = SchnorrBls12_381ArkworksConcreteDeps {
        entropy_call_deps,
        hashing_call_deps,
        chain_forms_call_deps,
        kem_call_deps,
        envelope_call_deps,
    };
    let member_declaration = decl.member_declaration().clone();
    let concrete = SchnorrBls12_381ArkworksConcrete::try_new(
        concrete_deps,
        SchnorrBls12_381ArkworksConcreteParams { declaration: decl },
    )
    .expect("real-inner-concrete SchnorrBls12_381ArkworksConcrete constructs cleanly");

    DeliveryProofCallDeps {
        members: BTreeMap::from([(
            DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            DeliveryProofRegisteredMember {
                declaration: member_declaration,
                port: concrete.into_port_box(),
            },
        )]),
    }
}

/// Covers: CD-01, CD-02, CD-03, CD-08, CR-09, E93, BRANCH-PROVE-MINT-SUCCESS, BRANCH-PROVE-TRANSFER-SUCCESS, BRANCH-VERIFY-SUCCESS
/// Contract: SchnorrBls12_381ArkworksConcrete satisfies proof_port::call::run_delivery_proof_producer_contract across every admitted ProveMint, ProveTransfer, and Verify stage when wired with EntropyPortSubstitute and real inner concretes.
/// Arrange: DeliveryProofCallDeps wired with real inner concretes and SchnorrBls12_381ArkworksValidSampleSource.
/// Act: run run_delivery_proof_producer_contract for SchnorrBls12_381Arkworks.
/// Assert: producer contract returns Ok verifying all admitted stages and outputs.
#[test]
fn proof_port_producer_contract_passes_with_real_inner_concretes() {
    // Arrange
    let deps = DeliveryProofProducerContractDeps {
        call_deps: build_real_inner_concrete_call_deps(1001),
        sample_source: Box::new(SchnorrBls12_381ArkworksValidSampleSource),
    };
    let params = DeliveryProofProducerContractParams {
        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
        cases_per_admitted_stage: 2,
        deterministic_seed: 2026_u64,
    };
    let payload = DeliveryProofProducerContractPayload {
        persisted_regressions: Vec::new(),
    };

    // Act
    let summary = run_delivery_proof_producer_contract(&deps, params, payload)
        .expect("producer contract must pass for SchnorrBls12_381Arkworks");

    // Assert
    assert_eq!(
        summary.identifier,
        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
    );
    assert!(summary.verified_stages >= 14);
    assert!(summary.verified_outputs >= 28);
} // proof_port_producer_contract_passes_with_real_inner_concretes

/// Covers: CD-01, CD-02, CD-03, CD-08, CR-09, BRANCH-PROVE-MINT-PRE-DECODE-ACCEPTANCE-REFUSAL, BRANCH-PROVE-TRANSFER-PRE-DECODE-ACCEPTANCE-OR-GRANT-SCOPE-REFUSAL, BRANCH-VERIFY-PRE-DECODE-ACCEPTANCE-OR-GRANT-SCOPE-REFUSAL
/// Contract: SchnorrBls12_381ArkworksConcrete satisfies proof_port::call::run_delivery_proof_consumer_contract across accepted forms, unaccepted descriptors, wrapper byte bounds, and malformed/cross-slot ValueRefusal with single-use recovery.
/// Arrange: DeliveryProofCallDeps wired with real inner concretes and SchnorrBls12_381ArkworksValidSampleSource.
/// Act: run run_delivery_proof_consumer_contract for SchnorrBls12_381Arkworks.
/// Assert: consumer contract returns Ok with positive tallies across accepted, unaccepted, boundary, and malformed checks.
#[test]
fn proof_port_consumer_contract_passes_with_real_inner_concretes() {
    // Arrange
    let deps = DeliveryProofConsumerContractDeps {
        call_deps: build_real_inner_concrete_call_deps(2002),
        sample_source: Box::new(SchnorrBls12_381ArkworksValidSampleSource),
    };
    let params = DeliveryProofConsumerContractParams {
        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
        cases_per_check: 2,
        deterministic_seed: 2027_u64,
    };
    let payload = DeliveryProofConsumerContractPayload {
        persisted_regressions: Vec::new(),
    };

    // Act
    let summary = run_delivery_proof_consumer_contract(&deps, params, payload)
        .expect("consumer contract must pass for SchnorrBls12_381Arkworks");

    // Assert
    assert_eq!(
        summary.identifier,
        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
    );
    assert!(summary.accepted_cases_verified > 0);
    assert!(summary.unaccepted_variants_refused > 0);
    assert!(summary.boundary_cases_verified > 0);
    assert!(summary.malformed_cases_refused > 0);
} // proof_port_consumer_contract_passes_with_real_inner_concretes
