//! End-to-end `S2`–`S8` failure-branch unit tests for `execute_root_restore_fsm` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use chain_forms_port::port::{DerivePrincipalInput, EvmPrincipalBindingInput};
use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParams, ChainRegisteredEndpoint,
    ChainRegisteredEndpointConstructorParams,
};
use chain_port::declaration::{
    ChainInputForms, ChainOperation, ChainStagePlanParamsOverrides,
    ReadAccountAndEnvelopeKeysInputFormsOverrides, build_chain_stage_plan_params,
    build_read_account_and_envelope_keys_input_forms,
};
use chain_port::ledger_views::{
    AccountDeviceSignerEntryOverrides, ArchiveEnvelopeLookupKey, ArchiveEnvelopeLookupKeyOverrides,
    ChainAccountStateViewOverrides, ChainIdentifier, ChainReadObservationContextOverrides,
    RecoveredArchiveEnvelope, RecoveredArchiveEnvelopeOverrides, SettlementReferenceOverrides,
    build_account_device_signer_entry, build_archive_envelope_lookup_key,
    build_chain_account_state_view, build_chain_read_observation_context,
    build_recovered_archive_envelope, build_settlement_reference,
};
use chain_port::port_substitute::{
    ChainPortSubstituteOverrides, ChainSubstituteInitialStateOverrides,
    build_chain_port_substitute, build_chain_substitute_initial_state,
};
use chain_port::quorum_view::{
    QuorumReadQuery, QuorumReferenceSelection, ReadQuorumViewDeps, ReadQuorumViewParamsOverrides,
    ReadQuorumViewPayloadOverrides, build_read_quorum_view_params, build_read_quorum_view_payload,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    ClockStagePlanParams, FreshnessWindowBoundsOverrides, build_clock_declaration,
    build_freshness_window_bounds,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use custody_port::call::{CustodyCallDeps, CustodyCallMember};
use custody_port::declaration::{
    CustodyIdentifier, CustodyMemberDeclarationOverrides, build_custody_member_declaration,
};
use custody_port::port::{
    RecoveredEntitlementEnvelope, RecoveredEntitlementEnvelopeOverrides,
    build_recovered_entitlement_envelope,
};
use custody_port::port_substitute::{
    CustodyPortSubstituteConstructorParamsOverrides, CustodySubstituteState,
    build_custody_port_substitute,
};
use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    build_compatibility_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
    PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentView, SignatureSchemeId, build_did_document_anchor,
};

use crate::recovery_bundle::{
    RecoveryBundleBindingStatus, RecoveryBundleSealDeps, RecoveryBundleSealKdfSelection,
    RecoveryBundleSecretMaterialOverrides, RecoveryUnlockSecret, SealRecoveryBundleParams,
    build_recovery_bundle_secret_material, seal_recovery_bundle,
};
use crate::settings::IdentityStageSettings;

use super::fsm_helpers::{compute_key_commitment, derive_principal_for_continuity};
use super::test_fsm::{WiredFsmEnv, block_on_ready, wire_fsm_env};
use super::{
    RestoreFsmParams, RestoreFsmParamsOverrides, RestoreFsmPayload, RestoreFsmPayloadOverrides,
    build_restore_fsm_params, build_restore_fsm_payload,
};

pub(super) struct E2eRestoreFixture {
    pub(super) env: WiredFsmEnv,
    pub(super) raw_bundle_json: Vec<u8>,
    pub(super) expected_principal: PrincipalId,
    pub(super) expected_handshake_commitment: HandshakeKeyCommitment,
    pub(super) expected_pq_anchor_commitment: PqKeyCommitment,
    pub(super) derived_principal_input: DerivePrincipalInput,
    pub(super) derived_handshake_pk: Vec<u8>,
    pub(super) derived_pq_pk: Vec<u8>,
    pub(super) archive_lookup_key: ArchiveEnvelopeLookupKey,
}

impl E2eRestoreFixture {
    pub(super) fn build_params<'a>(
        &self,
        settings: &'a IdentityStageSettings,
        overrides: RestoreFsmParamsOverrides,
    ) -> RestoreFsmParams<'a> {
        let clock_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
            declared_window_millis: Some(300_000_u64),
            ..FreshnessWindowBoundsOverrides::default()
        });
        let quorum_params = overrides.quorum_params.unwrap_or_else(|| {
            build_read_quorum_view_params(ReadQuorumViewParamsOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                plan_params: Some(build_chain_stage_plan_params(
                    ChainStagePlanParamsOverrides {
                        operation: Some(ChainOperation::ReadAccountAndEnvelopeKeys),
                        expected_chain: Some(ChainIdentifier::Base),
                        observation_correlation_scope: Some(Some(
                            ExecutionIdempotencyScopeKind::InnerFamilyCall,
                        )),
                        ..ChainStagePlanParamsOverrides::default()
                    },
                )),
                input_forms: Some(ChainInputForms::ReadAccountAndEnvelopeKeys(
                    build_read_account_and_envelope_keys_input_forms(
                        ReadAccountAndEnvelopeKeysInputFormsOverrides {
                            chain_identifier: Some(ChainIdentifier::Base),
                            ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                        },
                    ),
                )),
                clock_identifier: Some(ClockIdentifier::OsClock),
                clock_plan_params: Some(ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                    requested_form: ClockRequestForm::FreshnessWindowCheck(clock_bounds),
                }),
                tau_soft_seconds: Some(300_u32),
            })
        });
        build_restore_fsm_params(
            settings,
            RestoreFsmParamsOverrides {
                quorum_params: Some(quorum_params),
                ..overrides
            },
        )
    }

    pub(super) fn build_payload(&self, overrides: RestoreFsmPayloadOverrides) -> RestoreFsmPayload {
        let exec_key = overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                    ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
                },
            )
        });
        let head_ref = build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            ..SettlementReferenceOverrides::default()
        });
        let obs_ctx = build_chain_read_observation_context(ChainReadObservationContextOverrides {
            settlement_reference: Some(head_ref),
            observed_at_unix_millis: Some(1_700_000_060_000_u64),
            stage_idempotency_key: Some(Some(exec_key.into_stage_idempotency_key())),
            ..ChainReadObservationContextOverrides::default()
        });
        let quorum_payload = overrides.quorum_payload.unwrap_or_else(|| {
            build_read_quorum_view_payload(ReadQuorumViewPayloadOverrides {
                observation_context: Some(obs_ctx),
                reference_selection: Some(QuorumReferenceSelection::DiscoverCommonHead {
                    target_tier: SettlementTierIdentifier::Soft,
                }),
                query: Some(QuorumReadQuery::AccountAndEnvelopeKeys {
                    suite_filter: None,
                    account_principal: self.expected_principal.clone(),
                }),
                chain_pq_proof_companion: Some(None),
            })
        });
        let unlock = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 32_usize,
            }),
            secret_bytes: Some(vec![0x55_u8; 32_usize]),
        });
        build_restore_fsm_payload(RestoreFsmPayloadOverrides {
            execution_key: Some(exec_key),
            raw_bundle_json_bytes: Some(
                overrides
                    .raw_bundle_json_bytes
                    .unwrap_or_else(|| self.raw_bundle_json.clone()),
            ),
            unlock_secret: Some(
                overrides
                    .unlock_secret
                    .unwrap_or(RecoveryUnlockSecret::RecoveryKey256(unlock)),
            ),
            quorum_payload: Some(quorum_payload),
            expected_principal: Some(
                overrides
                    .expected_principal
                    .unwrap_or_else(|| self.expected_principal.clone()),
            ),
            expected_handshake_commitment: Some(
                overrides
                    .expected_handshake_commitment
                    .unwrap_or_else(|| self.expected_handshake_commitment.clone()),
            ),
            expected_pq_anchor_commitment: Some(
                overrides
                    .expected_pq_anchor_commitment
                    .unwrap_or_else(|| self.expected_pq_anchor_commitment.clone()),
            ),
            derived_principal_input: Some(
                overrides
                    .derived_principal_input
                    .unwrap_or_else(|| self.derived_principal_input.clone()),
            ),
            derived_handshake_public_key_bytes: Some(
                overrides
                    .derived_handshake_public_key_bytes
                    .unwrap_or_else(|| self.derived_handshake_pk.clone()),
            ),
            derived_pq_anchor_public_key_bytes: Some(
                overrides
                    .derived_pq_anchor_public_key_bytes
                    .unwrap_or_else(|| self.derived_pq_pk.clone()),
            ),
            ..overrides
        })
    }
}

pub(super) fn build_e2e_restore_fixture(
    onchain_pq_mismatch: bool,
    custody_state: CustodySubstituteState,
    empty_idempotency_store: bool,
    single_chain_endpoint: bool,
) -> E2eRestoreFixture {
    let mut env = wire_fsm_env();
    let ent_sub =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
    let mut ent_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    let _ = ent_members.insert(EntropyIdentifier::Os, Arc::new(ent_sub));
    let entropy_deps = EntropyCallDeps {
        members: ent_members,
    };

    let exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let stage_key = exec_key.into_stage_idempotency_key();

    let derived_handshake_pk = vec![0x42_u8; 2_592_usize];
    let derived_pq_pk = vec![0x44_u8; 2_592_usize];
    let hs_commit = compute_key_commitment(
        &env.hashing,
        hashing_port::declaration::HashingIdentifier::CtMerkle,
        stage_key,
        SignatureSchemeId::MlDsa87,
        &derived_handshake_pk,
    )
    .unwrap_or_else(|err| panic!("hs_commit failed: {err:?}"));
    let pq_commit = compute_key_commitment(
        &env.hashing,
        hashing_port::declaration::HashingIdentifier::CtMerkle,
        stage_key,
        SignatureSchemeId::MlDsa87,
        &derived_pq_pk,
    )
    .unwrap_or_else(|err| panic!("pq_commit failed: {err:?}"));

    let expected_handshake_commitment =
        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            view: HandshakeKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: hs_commit,
            },
        })
        .unwrap_or_else(|err| panic!("expected_handshake_commitment failed: {err:?}"));
    let expected_pq_anchor_commitment =
        PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
            form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: pq_commit,
            }),
        })
        .unwrap_or_else(|err| panic!("expected_pq_anchor_commitment failed: {err:?}"));

    let derived_principal_input = DerivePrincipalInput::EvmAccount(EvmPrincipalBindingInput {
        compatibility_statement: build_compatibility_statement_product(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
                ..CompatibilityStatementConstructorParamsOverrides::default()
            },
        ),
        handshake_key_commitment: expected_handshake_commitment.clone(),
        pq_key_commitment: expected_pq_anchor_commitment.clone(),
        did_document_anchor: build_did_document_anchor(Default::default()),
    });
    let (_, principal_bytes) = derive_principal_for_continuity(
        &env.chain_forms,
        chain_forms_port::declaration::ChainFormsIdentifier::Evm,
        stage_key,
        derived_principal_input.clone(),
    )
    .unwrap_or_else(|err| panic!("derive_principal_for_continuity failed: {err:?}"));
    let evm_arr: [u8; EVM_PRINCIPAL_ID_BYTES] = principal_bytes
        .as_slice()
        .try_into()
        .unwrap_or_else(|err| panic!("evm_arr conversion failed: {err:?}"));
    let expected_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: evm_arr }),
    })
    .unwrap_or_else(|err| panic!("expected_principal failed: {err:?}"));

    let unlock_secret = RecoveryUnlockSecret::RecoveryKey256(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 32_usize,
            }),
            secret_bytes: Some(vec![0x55_u8; 32_usize]),
        },
    ));
    let sealed = block_on_ready(seal_recovery_bundle(
        &RecoveryBundleSealDeps {
            entropy_deps: &entropy_deps,
            hashing_deps: &env.hashing,
            kdf_deps: &env.kdf,
            signature_deps: &env.signature,
        },
        SealRecoveryBundleParams {
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            principal_id: principal_bytes,
            signing_scheme: SignatureSchemeId::MlDsa87,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            handshake_commitment: hs_commit,
            pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            pq_anchor_commitment: pq_commit,
            caip2_chain_id: "eip155:8453".to_owned(),
            binding_status_at_backup: RecoveryBundleBindingStatus::BoundAtExport,
            kdf_selection: RecoveryBundleSealKdfSelection::RecoveryKeyKmac256,
            created_at_utc_secs: 1_700_000_000_u64,
            unlock_secret: &unlock_secret,
            execution_key: exec_key,
            provenance_signing: None,
        },
        build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides::default()),
    ))
    .unwrap_or_else(|err| panic!("seal_recovery_bundle failed: {err:?}"));

    let onchain_pq_commitment = if onchain_pq_mismatch {
        PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
            form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: [0xFE_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        })
        .unwrap_or_else(|err| panic!("onchain_pq_commitment failed: {err:?}"))
    } else {
        expected_pq_anchor_commitment.clone()
    };

    let head_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..SettlementReferenceOverrides::default()
    });
    let primary_signer = build_account_device_signer_entry(AccountDeviceSignerEntryOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        handshake_key_commitment: Some(expected_handshake_commitment.clone()),
        has_control_branch_permission: Some(true),
        has_pq_rotation_authority: Some(true),
        revoked_at_unix_seconds: Some(None),
        ..AccountDeviceSignerEntryOverrides::default()
    });
    let account_state = build_chain_account_state_view(ChainAccountStateViewOverrides {
        settlement_reference: Some(head_ref),
        account_principal: Some(expected_principal.clone()),
        primary_handshake_key: Some(expected_handshake_commitment.clone()),
        pq_key_commitment: Some(onchain_pq_commitment),
        device_signers: Some(vec![primary_signer]),
        registered_envelope_keys: Some(Vec::new()),
        ..ChainAccountStateViewOverrides::default()
    });
    let default_init = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..ChainSubstituteInitialStateOverrides::default()
    });
    let registry_contract = default_init
        .member_declaration()
        .service_capabilities()
        .registry_contract()
        .clone();
    let archive_lookup_key = build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        entitlement_contract: Some(registry_contract),
        ..ArchiveEnvelopeLookupKeyOverrides::default()
    });
    let seeded_archive: RecoveredArchiveEnvelope =
        build_recovered_archive_envelope(RecoveredArchiveEnvelopeOverrides {
            lookup_key: Some(archive_lookup_key.clone()),
            settlement_reference: Some(head_ref),
            ..RecoveredArchiveEnvelopeOverrides::default()
        });

    let ep_count: u8 = if single_chain_endpoint { 1_u8 } else { 3_u8 };
    let mut endpoints = Vec::new();
    for ordinal in 0_u8..ep_count {
        let init_state =
            build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                accounts_by_principal: Some(BTreeMap::from([(
                    expected_principal.clone(),
                    account_state.clone(),
                )])),
                archive_envelopes: Some(vec![seeded_archive.clone()]),
                ..ChainSubstituteInitialStateOverrides::default()
            });
        let ep_decl = init_state.member_declaration().clone();
        let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            initial_state: Some(init_state),
        });
        let ord = ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams { ordinal })
            .unwrap_or_else(|err| panic!("ChainEndpointOrdinal failed: {err:?}"));
        let reg = ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
            endpoint_ordinal: ord,
            declaration: ep_decl,
            port: Arc::new(sub),
        })
        .unwrap_or_else(|err| panic!("ChainRegisteredEndpoint failed: {err:?}"));
        endpoints.push(reg);
    }
    let chain_deps = ChainCallDeps::try_new(ChainCallDepsConstructorParams { endpoints })
        .unwrap_or_else(|err| panic!("ChainCallDeps failed: {err:?}"));

    let clock_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(300_000_u64),
        ..FreshnessWindowBoundsOverrides::default()
    });
    let clock_decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(clock_bounds),
        ])),
        ..ClockDeclarationOverrides::default()
    });
    let clock_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl.clone()),
        initial_wall_unix_millis: Some(1_700_000_060_000_u64),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let mut clock_members = BTreeMap::new();
    let _ = clock_members.insert(
        ClockIdentifier::OsClock,
        WiredClockMember {
            declaration: clock_decl,
            port: Box::new(clock_sub),
        },
    );
    env.quorum_view = ReadQuorumViewDeps {
        chain_deps,
        clock_deps: CallClockDeps {
            members: clock_members,
        },
    };

    let custody_sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(custody_state),
            ..CustodyPortSubstituteConstructorParamsOverrides::default()
        });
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
    env.custody = CustodyCallDeps {
        members: custody_members,
    };

    if empty_idempotency_store {
        env.idempotency_store = IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        };
    }

    E2eRestoreFixture {
        env,
        raw_bundle_json: sealed.canonical_json_bytes,
        expected_principal,
        expected_handshake_commitment,
        expected_pq_anchor_commitment,
        derived_principal_input,
        derived_handshake_pk,
        derived_pq_pk,
        archive_lookup_key,
    }
}

pub(super) fn make_overflow_envelopes(count: usize) -> Vec<RecoveredEntitlementEnvelope> {
    let base =
        build_recovered_entitlement_envelope(RecoveredEntitlementEnvelopeOverrides::default());
    vec![base; count]
}
