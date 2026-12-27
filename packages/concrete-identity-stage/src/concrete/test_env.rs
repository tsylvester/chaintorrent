//! Shared `#[cfg(test)]` wiring helpers constructing real in-process cryptographic concretes alongside OS/outside-service `port_substitute`s for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::call::ChainFormsCallDeps;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::{
    AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
    DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
    EncodeStatementTranscriptParams, EncodeStatementTranscriptPayload,
    EncodeStatementTranscriptReturn, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptPayload, EncodeUnsignedIntentTranscriptReturn,
    ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptReturn, IChainFormsPort,
};
use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParams, ChainRegisteredEndpoint,
    ChainRegisteredEndpointConstructorParams, PRIMARY_CHAIN_ENDPOINT_INDEX,
};
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port_substitute::{
    ChainPortSubstituteOverrides, ChainSubstituteInitialStateOverrides,
    build_chain_port_substitute, build_chain_substitute_initial_state,
};
use concrete_chain_forms_evm::concrete::{
    EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
};
use concrete_chain_forms_evm::settings::{
    EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
};
use concrete_envelope_elgamal_bls12_381_arkworks::concrete::{
    ElgamalBls12_381ArkworksConcrete, ElgamalBls12_381ArkworksConcreteConstructorParams,
};
use concrete_envelope_elgamal_bls12_381_arkworks::declaration::{
    DeclareMemberDeps as ElgamalDeclareMemberDeps,
    DeclareMemberParams as ElgamalDeclareMemberParams,
    DeclareMemberPayload as ElgamalDeclareMemberPayload, declare_member as declare_elgamal_member,
};
use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
    AdmitSettingsDeps as ElgamalAdmitSettingsDeps,
    AdmitSettingsParams as ElgamalAdmitSettingsParams, admit_settings as admit_elgamal_settings,
};
use concrete_hashing_blake3_bao::concrete::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingPayload, construct_blake3_bao_hashing,
};
use concrete_hashing_blake3_bao::settings::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use concrete_identity_publisher_authority::concrete::{
    PublisherAuthorityIdentityConcrete, PublisherAuthorityIdentityConcreteParams,
    PublisherAuthorityIdentityConcretePayload, PublisherAuthorityIdentityDeps,
};
use concrete_identity_publisher_authority::settings::PublisherAuthorityIdentitySettings;
use concrete_kdf_blake3_keyed::concrete::{Blake3KeyedKdf, Blake3KeyedKdfConstructorParams};
use concrete_kdf_blake3_keyed::declaration::{
    DeclareMemberDeps as Blake3DeclareMemberDeps, DeclareMemberParams as Blake3DeclareMemberParams,
    DeclareMemberPayload as Blake3DeclareMemberPayload,
    declare_member as declare_blake3_kdf_member,
};
use concrete_kdf_blake3_keyed::settings::{
    AdmitSettingsDeps as Blake3AdmitSettingsDeps, AdmitSettingsParams as Blake3AdmitSettingsParams,
    admit_settings as admit_blake3_kdf_settings,
};
use concrete_kdf_kmac256::concrete::{Kmac256Kdf, Kmac256KdfConstructorParams};
use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
use concrete_signature_ml_dsa_87::concrete::{
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParams,
    MlDsa87SignatureConcreteDeps,
};
use concrete_signature_ml_dsa_87::settings::{MlDsa87Settings, MlDsa87SettingsParams};
use concrete_signature_p256::concrete::{P256SignatureConcrete, P256SignatureConcreteParams};
use concrete_signature_p256::settings::{
    AdmitP256SettingsDeps, AdmitP256SettingsParams, admit_p256_settings,
};
use concrete_signature_secp256k1::concrete::{Secp256k1Concrete, Secp256k1ConcreteParams};
use concrete_signature_secp256k1::declaration::{Secp256k1Declaration, Secp256k1DeclarationParams};
use concrete_signature_secp256k1::settings::{
    AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, admit_secp256k1_settings,
};
use custody_port::call::{
    CustodyCallDeps, CustodyCallMember, CustodyCallParams, CustodyCallPayload, call_custody,
};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyKdfProfile, CustodyMemberDeclarationOverrides,
    CustodyStagePlanParams, CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode,
    DeviceRole, RoleAndFinalityScopedOperationPlan, SharedCompensableOperation,
    WrappingKeyProtectionKind, build_custody_member_declaration,
};
use custody_port::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope,
    ProvisionDeviceAndEnvelopeSecretsRequestOverrides,
    build_provision_device_and_envelope_secrets_request,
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
use envelope_port::call::EnvelopeCallDeps;
use envelope_port::declaration::EnvelopeIdentifier;
use envelope_port::port::IEnvelopePort;
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use identity_port::call::IdentityCallDeps;
use identity_port::declaration::IdentityIdentifier;
use identity_port::port::IIdentityPort;
use identity_stage_port::declaration::{
    IdentityCustodyCapability, IdentityDeviceRole, IdentitySigningOrigin,
    IdentityStageOperationPlanParams, IdentityStagePlanParameters,
    IdentityStagePlanParametersConstructorParams, IdentityStagePortParams,
};
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::KdfIdentifier;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
};
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;
use signature_port::port::ISignaturePort;

use super::{AccountLifecycleDeps, AccountLifecycleDepsOverrides, build_account_lifecycle_deps};

const MAX_TEST_POLLS: usize = 64_usize;

pub(super) fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_TEST_POLLS {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
    panic!("future did not resolve within {MAX_TEST_POLLS} polls");
}

struct PlanOnlyPqFormsPlaceholder;

impl IChainFormsPort for PlanOnlyPqFormsPlaceholder {
    fn derive_principal(
        &self,
        _p: DerivePrincipalParams,
        _pl: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        unreachable!("ChainFormsIdentifier::Pq concrete is plan-only")
    }
    fn encode_statement_transcript(
        &self,
        _p: EncodeStatementTranscriptParams,
        _pl: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        unreachable!("ChainFormsIdentifier::Pq concrete is plan-only")
    }
    fn encode_unsigned_intent_transcript(
        &self,
        _p: EncodeUnsignedIntentTranscriptParams,
        _pl: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        unreachable!("ChainFormsIdentifier::Pq concrete is plan-only")
    }
    fn assemble_signed_intent(
        &self,
        _p: AssembleSignedIntentParams,
        _pl: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        unreachable!("ChainFormsIdentifier::Pq concrete is plan-only")
    }
    fn extract_signed_intent_transcript(
        &self,
        _p: ExtractSignedIntentTranscriptParams,
        _pl: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        unreachable!("ChainFormsIdentifier::Pq concrete is plan-only")
    }
}

pub(super) fn build_real_kdf_call_deps() -> KdfCallDeps {
    let kdf_settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
        document: serde_json::Value::Object(serde_json::Map::new()),
    })
    .unwrap_or_else(|_| unreachable!());
    let kmac = Kmac256Kdf::try_new(Kmac256KdfConstructorParams {
        member: KdfIdentifier::Kmac256,
        settings: kdf_settings,
    })
    .unwrap_or_else(|_| unreachable!());
    let blake3_settings = admit_blake3_kdf_settings(
        &Blake3AdmitSettingsDeps {},
        Blake3AdmitSettingsParams {},
        serde_json::json!({}),
    )
    .unwrap_or_else(|_| unreachable!());
    let blake3_decl = declare_blake3_kdf_member(
        &Blake3DeclareMemberDeps {},
        Blake3DeclareMemberParams {},
        Blake3DeclareMemberPayload {
            settings: blake3_settings.settings,
        },
    )
    .unwrap_or_else(|_| unreachable!())
    .declaration;
    let blake3_kdf = Blake3KeyedKdf::new(Blake3KeyedKdfConstructorParams {
        declaration: blake3_decl,
    });
    let mut members = BTreeMap::new();
    let _ = members.insert(KdfIdentifier::Kmac256, kmac.into_port_handle());
    let _ = members.insert(KdfIdentifier::Blake3Keyed, Arc::new(blake3_kdf));
    KdfCallDeps { members }
}

pub(super) fn build_real_hashing_call_deps() -> HashingCallDeps {
    let hash_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    })
    .unwrap_or_else(|_| unreachable!());
    let hash_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(hash_settings),
    })
    .unwrap_or_else(|_| unreachable!());
    let member_decl = hash_decl.member_declaration().clone();
    let hash_concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
        settings: hash_settings,
        declaration: hash_decl,
    });
    let bao_settings = admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    )
    .unwrap_or_else(|_| unreachable!());
    let bao_member = construct_blake3_bao_hashing(
        &ConstructBlake3BaoHashingDeps {},
        ConstructBlake3BaoHashingParams {},
        ConstructBlake3BaoHashingPayload {
            settings: bao_settings.settings,
        },
    )
    .unwrap_or_else(|_| unreachable!())
    .member;
    let mut members = BTreeMap::new();
    let _ = members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: member_decl,
            port: Arc::new(hash_concrete),
        },
    );
    let _ = members.insert(HashingIdentifier::Blake3Bao, bao_member);
    HashingCallDeps { members }
}

pub(super) fn build_provisioned_custody_call_deps() -> CustodyCallDeps {
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let mut members = BTreeMap::new();
    let _ = members.insert(
        CustodyIdentifier::Keyring,
        CustodyCallMember {
            declaration: build_custody_member_declaration(
                CustodyMemberDeclarationOverrides::default(),
            ),
            port: Arc::new(sub),
        },
    );
    let deps = CustodyCallDeps { members };
    for (role, tag) in [(DeviceRole::Root, 0xD1_u8), (DeviceRole::Reader, 0xD2_u8)] {
        let plan_params = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
            operation_plan: RoleAndFinalityScopedOperationPlan::SharedCompensable {
                device_role: role,
                operation: SharedCompensableOperation::ProvisionDeviceAndEnvelopeSecrets,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
            expected_blob_version: CustodyBlobVersion::V1,
            wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
            kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
            user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            admits_crash_repetition: false,
        });
        let req = build_provision_device_and_envelope_secrets_request(
            ProvisionDeviceAndEnvelopeSecretsRequestOverrides::default(),
        );
        let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            stage_identity_digest: Some([tag; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
        let _ = block_on_ready(call_custody(
            &deps,
            CustodyCallParams {
                identifier: CustodyIdentifier::Keyring,
                plan_params,
            },
            CustodyCallPayload {
                idempotency_key: key,
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                    CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(req)),
                )),
            },
        ))
        .unwrap_or_else(|err| panic!("failed to provision custody substitute for {role:?}: {err}"));
    }
    deps
}

pub(super) fn build_real_stage_deps(
    overrides: AccountLifecycleDepsOverrides,
) -> AccountLifecycleDeps {
    let ent_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    let ent_decl = ent_sub.effective_declaration();
    let mut ent_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    let _ = ent_members.insert(EntropyIdentifier::Os, Arc::new(ent_sub));
    let entropy_deps = EntropyCallDeps {
        members: ent_members,
    };

    let hashing = overrides
        .hashing
        .unwrap_or_else(build_real_hashing_call_deps);
    let kdf = overrides.kdf.unwrap_or_else(build_real_kdf_call_deps);

    let ent_draw_bounds = ent_decl.draw_bounds();
    let sig_settings = MlDsa87Settings::new(MlDsa87SettingsParams {});
    let sig_concrete =
        MlDsa87SignatureConcrete::try_new(MlDsa87SignatureConcreteConstructorParams {
            settings: sig_settings,
            inner_entropy_declaration: ent_decl,
            deps: MlDsa87SignatureConcreteDeps {
                entropy_deps: entropy_deps.clone(),
                call_entropy,
            },
        })
        .unwrap_or_else(|_| unreachable!());
    let secp_settings = admit_secp256k1_settings(
        &AdmitSecp256k1SettingsDeps {},
        AdmitSecp256k1SettingsParams {},
        serde_json::json!({}),
    )
    .unwrap_or_else(|_| unreachable!());
    let secp_concrete = Secp256k1Concrete::new(Secp256k1ConcreteParams {
        declaration: Secp256k1Declaration::new(Secp256k1DeclarationParams {
            settings: secp_settings.settings,
        }),
    });
    let p256_settings = admit_p256_settings(
        &AdmitP256SettingsDeps {},
        AdmitP256SettingsParams {},
        serde_json::json!({}),
    )
    .unwrap_or_else(|_| unreachable!());
    let p256_concrete = P256SignatureConcrete::new(P256SignatureConcreteParams {
        settings: p256_settings,
    });
    let mut sig_members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
    let _ = sig_members.insert(SignatureIdentifier::MlDsa87, Arc::new(sig_concrete));
    let _ = sig_members.insert(SignatureIdentifier::Secp256k1, Arc::new(secp_concrete));
    let _ = sig_members.insert(SignatureIdentifier::P256, Arc::new(p256_concrete));
    let signature = overrides.signature.unwrap_or(SignatureCallDeps {
        members: sig_members,
    });

    let cf_settings = EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {});
    let cf_concrete = EvmChainFormsConcrete::new(EvmChainFormsConcreteConstructorParams {
        settings: cf_settings,
    });
    let mut cf_members: BTreeMap<ChainFormsIdentifier, Arc<dyn IChainFormsPort>> = BTreeMap::new();
    let _ = cf_members.insert(ChainFormsIdentifier::Evm, Arc::new(cf_concrete));
    let _ = cf_members.insert(
        ChainFormsIdentifier::Pq,
        Arc::new(PlanOnlyPqFormsPlaceholder),
    );
    let chain_forms = overrides.chain_forms.unwrap_or(ChainFormsCallDeps {
        members: cf_members,
    });

    let env_settings = admit_elgamal_settings(
        &ElgamalAdmitSettingsDeps {},
        ElgamalAdmitSettingsParams {},
        serde_json::json!({}),
    )
    .unwrap_or_else(|_| unreachable!())
    .settings;
    let env_decl = declare_elgamal_member(
        &ElgamalDeclareMemberDeps {},
        ElgamalDeclareMemberParams {
            entropy_member_draw_bounds: ent_draw_bounds,
        },
        ElgamalDeclareMemberPayload {
            settings: env_settings,
        },
    )
    .unwrap_or_else(|_| unreachable!())
    .declaration;
    let env_concrete = ElgamalBls12_381ArkworksConcrete::try_new(
        ElgamalBls12_381ArkworksConcreteConstructorParams {
            declaration: env_decl,
            entropy_deps: entropy_deps.clone(),
            hashing_deps: hashing.clone(),
        },
    )
    .unwrap_or_else(|_| unreachable!());
    let mut env_members: BTreeMap<EnvelopeIdentifier, Arc<dyn IEnvelopePort>> = BTreeMap::new();
    let _ = env_members.insert(
        EnvelopeIdentifier::ElgamalBls12_381Arkworks,
        Arc::new(env_concrete),
    );
    let envelope = overrides.envelope.unwrap_or(EnvelopeCallDeps {
        members: env_members,
    });

    let ordinal = ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams {
        ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX,
    })
    .unwrap_or_else(|_| unreachable!());
    let base_state = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..ChainSubstituteInitialStateOverrides::default()
    });
    let base_decl = base_state.member_declaration().clone();
    let base_sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        initial_state: Some(base_state),
    });
    let pq_state = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..ChainSubstituteInitialStateOverrides::default()
    });
    let pq_decl = pq_state.member_declaration().clone();
    let pq_sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        initial_state: Some(pq_state),
    });
    let id_chain_deps = ChainCallDeps::try_new(ChainCallDepsConstructorParams {
        endpoints: vec![
            ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
                endpoint_ordinal: ordinal,
                declaration: base_decl,
                port: Arc::new(base_sub),
            })
            .unwrap_or_else(|_| unreachable!()),
            ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
                endpoint_ordinal: ordinal,
                declaration: pq_decl,
                port: Arc::new(pq_sub),
            })
            .unwrap_or_else(|_| unreachable!()),
        ],
    })
    .unwrap_or_else(|_| unreachable!());
    let pub_settings = PublisherAuthorityIdentitySettings::try_from_json_bytes(b"{}")
        .unwrap_or_else(|_| unreachable!());
    let pub_concrete = PublisherAuthorityIdentityConcrete::try_new(
        PublisherAuthorityIdentityDeps {
            hashing_call_deps: hashing.clone(),
            signature_call_deps: signature.clone(),
            chain_forms_call_deps: chain_forms.clone(),
            chain_call_deps: id_chain_deps,
        },
        PublisherAuthorityIdentityConcreteParams {
            hashing_identifier: HashingIdentifier::CtMerkle,
            ml_dsa_87_signature_identifier: SignatureIdentifier::MlDsa87,
            chain_endpoint_ordinal: ChainEndpointOrdinal::try_new(
                ChainEndpointOrdinalConstructorParams {
                    ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX,
                },
            )
            .unwrap_or_else(|_| unreachable!()),
            minimum_chain_settlement_tier: SettlementTierIdentifier::Soft,
        },
        PublisherAuthorityIdentityConcretePayload {
            settings: pub_settings,
        },
    )
    .unwrap_or_else(|_| unreachable!());
    let mut id_members: BTreeMap<IdentityIdentifier, Arc<dyn IIdentityPort>> = BTreeMap::new();
    let _ = id_members.insert(
        IdentityIdentifier::PublisherAuthority,
        Arc::new(pub_concrete),
    );
    let identity = overrides.identity.unwrap_or(IdentityCallDeps {
        members: id_members,
    });

    let custody = overrides
        .custody
        .unwrap_or_else(build_provisioned_custody_call_deps);

    build_account_lifecycle_deps(AccountLifecycleDepsOverrides {
        entropy: Some(overrides.entropy.unwrap_or(entropy_deps)),
        hashing: Some(hashing),
        kdf: Some(kdf),
        signature: Some(signature),
        chain_forms: Some(chain_forms),
        envelope: Some(envelope),
        custody: Some(custody),
        identity: Some(identity),
        ..overrides
    })
}

pub(super) fn make_evm_port_params(
    op_params: IdentityStageOperationPlanParams,
) -> IdentityStagePortParams {
    let caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 8_453_u64,
    })
    .unwrap_or_else(|_| unreachable!());
    let plan_params =
        IdentityStagePlanParameters::try_new(IdentityStagePlanParametersConstructorParams {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            caip2_chain_id: caip2,
            signing_origin: IdentitySigningOrigin::LocalCustodyKey,
            acting_device_role: IdentityDeviceRole::Root,
            required_custody_capabilities: IdentityCustodyCapability::ALL.into_iter().collect(),
            admit_crash_repetition: false,
            operation_params: op_params,
        })
        .unwrap_or_else(|_| unreachable!());
    IdentityStagePortParams { plan_params }
}
