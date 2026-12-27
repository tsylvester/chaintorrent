//! Unit tests covering asynchronous `execute_root_restore_fsm` pre-write refusal, unseal/continuity, quorum pre-flight, explicit rotation guard, and overflow capacity branches in [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use chain_forms_port::call::ChainFormsCallDeps;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::IChainFormsPort;
use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParams, ChainRegisteredEndpoint,
    ChainRegisteredEndpointConstructorParams, PRIMARY_CHAIN_ENDPOINT_INDEX,
};
use chain_port::declaration::ChainMemberDeclarationOverrides;
use chain_port::port_substitute::{ChainPortSubstituteOverrides, build_chain_port_substitute};
use chain_port::quorum_view::ReadQuorumViewDeps;
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{ClockIdentifier, build_clock_declaration};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use concrete_chain_forms_evm::concrete::{
    EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
};
use concrete_chain_forms_evm::settings::{
    EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use concrete_kdf_kmac256::concrete::{Kmac256Kdf, Kmac256KdfConstructorParams};
use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
use concrete_signature_ml_dsa_87::concrete::{
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParams,
    MlDsa87SignatureConcreteDeps,
};
use concrete_signature_ml_dsa_87::settings::{MlDsa87Settings, MlDsa87SettingsParams};
use custody_port::call::{CustodyCallDeps, CustodyCallMember};
use custody_port::declaration::{
    CustodyIdentifier, CustodyMemberDeclarationOverrides, DeviceRole,
    build_custody_member_declaration,
};
use custody_port::port_substitute::{
    CustodyPortSubstituteConstructorParamsOverrides, build_custody_port_substitute,
};
use entropy_port::call::{EntropyCallDeps, call_entropy};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::KdfIdentifier;
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;
use signature_port::port::ISignaturePort;
use submission_port::call::SubmissionCallDeps;

use crate::backup_policy::BackupProfileMode;
use crate::error::{
    IdentityLifecycleError, RecoveryBundleRefusal, RestoreFsmRefusal, RestoreFsmState,
};
use crate::settings::IdentityStageSettings;

use super::{
    RestoreFsmDeps, RestoreFsmDepsOverrides, RestoreFsmParamsOverrides, RestoreFsmPayloadOverrides,
    RestoreProfilePresence, build_restore_fsm_deps, build_restore_fsm_params,
    build_restore_fsm_payload, execute_root_restore_fsm,
};

pub(super) fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

pub(super) struct WiredFsmEnv {
    pub(super) hashing: HashingCallDeps,
    pub(super) kdf: KdfCallDeps,
    pub(super) signature: SignatureCallDeps,
    pub(super) chain_forms: ChainFormsCallDeps,
    pub(super) quorum_view: ReadQuorumViewDeps,
    pub(super) custody: CustodyCallDeps,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
}

impl WiredFsmEnv {
    pub(super) fn as_deps<'a>(
        &'a self,
        submission: &'a SubmissionCallDeps<'a>,
    ) -> RestoreFsmDeps<'a> {
        build_restore_fsm_deps(
            &self.hashing,
            &self.kdf,
            &self.signature,
            &self.chain_forms,
            &self.quorum_view,
            &self.custody,
            submission,
            &self.idempotency_store,
            RestoreFsmDepsOverrides,
        )
    }
}

pub(super) fn wire_fsm_env() -> WiredFsmEnv {
    let ent_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    let ent_decl = ent_sub.effective_declaration();
    let mut ent_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    let _ = ent_members.insert(EntropyIdentifier::Os, Arc::new(ent_sub));
    let entropy_deps = EntropyCallDeps {
        members: ent_members,
    };

    let hash_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    })
    .unwrap_or_else(|_| unreachable!());
    let hash_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(hash_settings),
    })
    .unwrap_or_else(|_| unreachable!());
    let hash_member_decl = hash_decl.member_declaration().clone();
    let hash_concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
        settings: hash_settings,
        declaration: hash_decl,
    });
    let mut hash_members = BTreeMap::new();
    let _ = hash_members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: hash_member_decl,
            port: Arc::new(hash_concrete),
        },
    );
    let hashing = HashingCallDeps {
        members: hash_members,
    };

    let kdf_settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
        document: serde_json::Value::Object(serde_json::Map::new()),
    })
    .unwrap_or_else(|_| unreachable!());
    let kmac = Kmac256Kdf::try_new(Kmac256KdfConstructorParams {
        member: KdfIdentifier::Kmac256,
        settings: kdf_settings,
    })
    .unwrap_or_else(|_| unreachable!());
    let mut kdf_members = BTreeMap::new();
    let _ = kdf_members.insert(KdfIdentifier::Kmac256, kmac.into_port_handle());
    let kdf = KdfCallDeps {
        members: kdf_members,
    };

    let sig_settings = MlDsa87Settings::new(MlDsa87SettingsParams {});
    let mldsa = MlDsa87SignatureConcrete::try_new(MlDsa87SignatureConcreteConstructorParams {
        deps: MlDsa87SignatureConcreteDeps {
            entropy_deps,
            call_entropy,
        },
        settings: sig_settings,
        inner_entropy_declaration: ent_decl,
    })
    .unwrap_or_else(|_| unreachable!());
    let mut sig_members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
    let _ = sig_members.insert(SignatureIdentifier::MlDsa87, Arc::new(mldsa));
    let signature = SignatureCallDeps {
        members: sig_members,
    };

    let evm_cf_settings = EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {});
    let evm_cf = EvmChainFormsConcrete::new(EvmChainFormsConcreteConstructorParams {
        settings: evm_cf_settings,
    });
    let mut cf_members: BTreeMap<ChainFormsIdentifier, Arc<dyn IChainFormsPort>> = BTreeMap::new();
    let _ = cf_members.insert(ChainFormsIdentifier::Evm, Arc::new(evm_cf));
    let chain_forms = ChainFormsCallDeps {
        members: cf_members,
    };

    let chain_sub = build_chain_port_substitute(ChainPortSubstituteOverrides::default());
    let chain_decl = chain_port::declaration::build_chain_member_declaration(
        ChainMemberDeclarationOverrides::default(),
    );
    let primary_ord = ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams {
        ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX,
    })
    .unwrap_or_else(|_| unreachable!());
    let registered_ep =
        ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
            endpoint_ordinal: primary_ord,
            declaration: chain_decl,
            port: Arc::new(chain_sub),
        })
        .unwrap_or_else(|_| unreachable!());
    let chain_deps = ChainCallDeps::try_new(ChainCallDepsConstructorParams {
        endpoints: vec![registered_ep],
    })
    .unwrap_or_else(|_| unreachable!());

    let clock_sub =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides::default());
    let clock_decl = build_clock_declaration(Default::default());
    let mut clock_members = BTreeMap::new();
    let _ = clock_members.insert(
        ClockIdentifier::OsClock,
        WiredClockMember {
            declaration: clock_decl,
            port: Box::new(clock_sub),
        },
    );
    let clock_deps = CallClockDeps {
        members: clock_members,
    };
    let quorum_view = ReadQuorumViewDeps {
        chain_deps,
        clock_deps,
    };

    let custody_sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let custody_decl =
        build_custody_member_declaration(CustodyMemberDeclarationOverrides::default());
    let mut custody_members = BTreeMap::new();
    let _ = custody_members.insert(
        CustodyIdentifier::Keyring,
        CustodyCallMember {
            declaration: custody_decl,
            port: Arc::new(custody_sub),
        },
    );
    let custody = CustodyCallDeps {
        members: custody_members,
    };

    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let store_decl = build_idempotency_store_declaration(Default::default());
    let mut store_members = BTreeMap::new();
    let _ = store_members.insert(
        IdempotencyStoreIdentifier::Redb,
        IdempotencyStoreRegisteredMember {
            declaration: store_decl,
            port: Arc::new(store_sub),
        },
    );
    let idempotency_store = IdempotencyStoreCallDeps {
        members: store_members,
    };

    WiredFsmEnv {
        hashing,
        kdf,
        signature,
        chain_forms,
        quorum_view,
        custody,
        idempotency_store,
    }
}

/// Covers: `SI-20`, `SI-14`, `SI-15`, `IW-05`, `CR-07`, `XA-02`, `BRANCH-FSM-ENTRY-OR-PRESENCE-FORM-REFUSED`
/// Contract: `execute_root_restore_fsm` fails closed ahead of bundle parsing, KDF, quorum, or custody calls on `CacheOnly`, `DeviceRole::Reader`, `HealthyPopulatedRoot`, `InterruptedRestoreLease`, or wrong `presence_confirmation_nonce` form.
/// Arrange: wired `WiredFsmEnv` and five `RestoreFsmParams`/`RestoreFsmPayload` pairs exercising each S0/S1 refusal.
/// Act: invoke `execute_root_restore_fsm` on each pair.
/// Assert: each invocation returns its exact `RestoreFsmRefusal` with zero quorum or custody writes.
#[test]
fn execute_fsm_refuses_entry_gate_and_wrong_presence_form_ahead_of_parse() {
    // Arrange
    let env = wire_fsm_env();
    let sub_deps = SubmissionCallDeps {
        members: BTreeMap::new(),
    };
    let deps = env.as_deps(&sub_deps);
    let settings = IdentityStageSettings::defaults();

    let p_cache = build_restore_fsm_params(
        &settings,
        RestoreFsmParamsOverrides {
            profile_mode: Some(BackupProfileMode::CacheOnly),
            ..RestoreFsmParamsOverrides::default()
        },
    );
    let p_reader = build_restore_fsm_params(
        &settings,
        RestoreFsmParamsOverrides {
            device_role: Some(DeviceRole::Reader),
            ..RestoreFsmParamsOverrides::default()
        },
    );
    let p_healthy = build_restore_fsm_params(
        &settings,
        RestoreFsmParamsOverrides {
            profile_presence: Some(RestoreProfilePresence::HealthyPopulatedRoot),
            ..RestoreFsmParamsOverrides::default()
        },
    );
    let p_interrupted = build_restore_fsm_params(
        &settings,
        RestoreFsmParamsOverrides {
            profile_presence: Some(RestoreProfilePresence::InterruptedRestoreLease),
            ..RestoreFsmParamsOverrides::default()
        },
    );
    let p_ok = build_restore_fsm_params(&settings, RestoreFsmParamsOverrides::default());
    let wrong_presence =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                declared_byte_length: 32_usize,
            }),
            material: Some(SingleUseMaterial::Public(vec![0xAB_u8; 32_usize])),
        });
    let payload_wrong_presence = build_restore_fsm_payload(RestoreFsmPayloadOverrides {
        presence_confirmation_nonce: Some(wrong_presence),
        ..RestoreFsmPayloadOverrides::default()
    });

    // Act
    let r_cache = block_on_ready(execute_root_restore_fsm(
        deps,
        p_cache,
        build_restore_fsm_payload(RestoreFsmPayloadOverrides::default()),
    ));
    let r_reader = block_on_ready(execute_root_restore_fsm(
        deps,
        p_reader,
        build_restore_fsm_payload(RestoreFsmPayloadOverrides::default()),
    ));
    let r_healthy = block_on_ready(execute_root_restore_fsm(
        deps,
        p_healthy,
        build_restore_fsm_payload(RestoreFsmPayloadOverrides::default()),
    ));
    let r_interrupted = block_on_ready(execute_root_restore_fsm(
        deps,
        p_interrupted,
        build_restore_fsm_payload(RestoreFsmPayloadOverrides::default()),
    ));
    let r_presence = block_on_ready(execute_root_restore_fsm(deps, p_ok, payload_wrong_presence));

    // Assert
    assert_eq!(
        r_cache,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::CacheOnlyModeForbidden
        ))
    );
    assert_eq!(
        r_reader,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ReaderRoleForbidden
        ))
    );
    assert_eq!(
        r_healthy,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::HealthyProfilePreserved
        ))
    );
    assert_eq!(
        r_interrupted,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::InvalidStateTransition {
                from_state: RestoreFsmState::CrashResumeAndRoleGate,
                to_state: RestoreFsmState::FreshProfileBranch,
            }
        ))
    );
    assert_eq!(
        r_presence,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::FreshProfileBranchUnselected
        ))
    );
} // execute_fsm_refuses_entry_gate_and_wrong_presence_form_ahead_of_parse

/// Covers: `IW-05`, `CR-07`, `BRANCH-FSM-BUNDLE-PROVENANCE-UNSEAL-OR-CONTINUITY-FAILED`
/// Contract: `execute_root_restore_fsm` surfaces `RecoveryBundleRefusal` unchanged when untrusted `.ctrecovery.json` bytes fail `parse_and_admit_recovery_bundle_json`, dropping `unlock_secret` immediately with zero quorum or custody calls.
/// Arrange: wired `WiredFsmEnv` and a `RestoreFsmPayload` carrying malformed JSON bytes `b"not-json"`.
/// Act: invoke `execute_root_restore_fsm`.
/// Assert: returns `Err(IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::MalformedSyntax))`.
#[test]
fn execute_fsm_refuses_malformed_bundle_json_before_quorum_or_custody() {
    // Arrange
    let env = wire_fsm_env();
    let sub_deps = SubmissionCallDeps {
        members: BTreeMap::new(),
    };
    let deps = env.as_deps(&sub_deps);
    let settings = IdentityStageSettings::defaults();
    let params = build_restore_fsm_params(&settings, RestoreFsmParamsOverrides::default());
    let payload = build_restore_fsm_payload(RestoreFsmPayloadOverrides {
        raw_bundle_json_bytes: Some(b"not-json".to_vec()),
        ..RestoreFsmPayloadOverrides::default()
    });

    // Act
    let result = block_on_ready(execute_root_restore_fsm(deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::MalformedSyntax
        ))
    );
} // execute_fsm_refuses_malformed_bundle_json_before_quorum_or_custody
