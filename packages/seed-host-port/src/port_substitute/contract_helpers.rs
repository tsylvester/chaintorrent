//! Deterministic `proptest` sample pre-generation, entry-mode dispatch, subject-factory harness adapter, and refusal-matching helpers for [`super::run_seed_host_port_contract`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind, MerkleRoot,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, EncodePieceGeometryParams,
    PieceGeometry, PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize,
    PieceSizeConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MAGNET_BTIH_PREFIX, MerkleStreamLocatorView,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
    SwarmLocatorView,
};

use crate::call::{
    ISeedHostContractHarness, MaterializeMerkleFixtureFuture, MaterializeMerkleFixtureParams,
    MaterializeMerkleFixturePayload, ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload,
    SeedHostCallDeps, SeedHostCallParams, SeedHostCallPayload, SeedHostContractEntryMode,
    SeedHostContractError, SeedHostMemberHandle, SeedHostMerkleObjectFixture,
    SpawnHarnessMemberFuture, SpawnHarnessMemberParams, SpawnHarnessMemberPayload, call_seed_host,
};
use crate::declaration::{
    ObjectSeedingDirective, SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams,
    SeedHostDeclaration, SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostInput, SeedHostInputConstructorParams, SeedHostInvocationEnvelope,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOperationPayload, SeedHostOutput,
    SeedHostPinCustodyRequest, SeedHostPinCustodyRequestConstructorParams, SeedHostPlanParams,
    SeedHostPlanParamsConstructorParams, SeedHostQuotaMode, SeedHostSingleUseTicket,
    SeedHostSingleUseTicketConstructorParams, SeedHostSingleUseTicketPayload,
    VoluntaryHoldingPolicy,
};
use crate::error::{SeedHostBoundaryError, SeedHostDisposition};
use crate::port::{SeedHostPortParams, SeedHostPortPayload, SeedHostPortReturn};

use super::interface::{
    PrepareSeedHostContractSubjectParams, PrepareSeedHostContractSubjectPayload,
    PreparedSeedHostContractSubject, ReadPortSubjectDeclarationParams,
    ReadPortSubjectDeclarationPayload, SeedHostPortContractCheck, SeedHostPortContractError,
    SharedSeedHostPortContractSubjectFactory,
};
use super::interface_contract::{MakeOptionalNonceTicketPairReturn, OptionalNonceTicketPair};
use super::invoke_crypto::encode_lowercase_hex;

pub(super) struct SubjectFactoryHarnessAdapter {
    pub(super) subject_factory: SharedSeedHostPortContractSubjectFactory,
    pub(super) initial_unix_millis: u64,
}

impl ISeedHostContractHarness for SubjectFactoryHarnessAdapter {
    fn read_declaration(
        &self,
        _params: ReadHarnessDeclarationParams,
        _payload: ReadHarnessDeclarationPayload,
    ) -> SeedHostDeclaration {
        self.subject_factory.read_subject_declaration(
            ReadPortSubjectDeclarationParams,
            ReadPortSubjectDeclarationPayload,
        )
    }

    fn spawn_member<'a>(
        &'a self,
        params: SpawnHarnessMemberParams,
        _payload: SpawnHarnessMemberPayload,
    ) -> SpawnHarnessMemberFuture<'a> {
        let initial_unix_millis = self.initial_unix_millis;
        let fut = self.subject_factory.prepare_port_contract_subject(
            PrepareSeedHostContractSubjectParams {
                declaration: params.declaration,
                initial_unix_millis,
            },
            PrepareSeedHostContractSubjectPayload,
        );
        Box::pin(async move {
            let prepared = fut
                .await
                .map_err(|err| SeedHostContractError::HarnessSetup {
                    detail: err.to_string(),
                })?;
            Ok(prepared.member_handle)
        })
    }

    fn materialize_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a> {
        self.subject_factory
            .materialize_subject_merkle_fixture(params, payload)
    }
}

#[derive(Clone)]
pub(super) struct ContractSampleSeed {
    pub(super) fill_a: u8,
    pub(super) fill_b: u8,
    pub(super) fill_c: u8,
    pub(super) nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES],
    pub(super) ticket_fill: u8,
}

pub(super) fn pregenerate_contract_samples(
    deterministic_seed: [u8; 32],
    count: u32,
) -> Vec<ContractSampleSeed> {
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &deterministic_seed),
    );
    let strategy = (
        1_u8..=250_u8,
        1_u8..=250_u8,
        1_u8..=250_u8,
        proptest::array::uniform32(1_u8..=250_u8),
        1_u8..=250_u8,
    );
    let mut out = Vec::new();
    let capped = usize::try_from(count)
        .unwrap_or(1_usize)
        .clamp(1_usize, 8_usize);
    for idx in 0..capped {
        let sample = match strategy.new_tree(&mut runner) {
            Ok(tree) => {
                let (a, b, c, nonce, tf) = tree.current();
                let b_distinct = if b == a {
                    a.wrapping_add(1_u8).max(1_u8)
                } else {
                    b
                };
                let c_distinct = if c == a || c == b_distinct {
                    b_distinct.wrapping_add(1_u8).max(1_u8)
                } else {
                    c
                };
                ContractSampleSeed {
                    fill_a: a,
                    fill_b: b_distinct,
                    fill_c: c_distinct,
                    nonce,
                    ticket_fill: tf,
                }
            }
            Err(_) => {
                let offset = u8::try_from(idx).unwrap_or(0_u8);
                ContractSampleSeed {
                    fill_a: 0x11_u8.wrapping_add(offset).max(1_u8),
                    fill_b: 0x41_u8.wrapping_add(offset).max(1_u8),
                    fill_c: 0x71_u8.wrapping_add(offset).max(1_u8),
                    nonce: [0x21_u8.wrapping_add(offset).max(1_u8); CUSTODY_CHALLENGE_NONCE_BYTES],
                    ticket_fill: 0x91_u8.wrapping_add(offset).max(1_u8),
                }
            }
        };
        out.push(sample);
    }
    out
}

pub(super) struct SelectedDefaults {
    pub(super) scheme_id: CommitmentSchemeId,
    pub(super) merkle_codec: MerkleCodecKind,
    pub(super) swarm_codec: SwarmCodecKind,
    pub(super) locator_kind: SwarmLocatorKind,
    pub(super) geometry_form: Option<PieceGeometryForm>,
    pub(super) nonce_ticket_form: Option<SingleUseFormDescriptor>,
}

pub(super) fn pick_declaration_defaults(declaration: &SeedHostDeclaration) -> SelectedDefaults {
    let scheme_id = declaration
        .authority_scope()
        .admitted_commitment_schemes()
        .iter()
        .next()
        .copied()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let merkle_codec = declaration
        .accepted_merkle_codecs()
        .iter()
        .next()
        .copied()
        .unwrap_or(MerkleCodecKind::FieldFrame);
    let swarm_codec = declaration
        .accepted_swarm_codecs()
        .iter()
        .next()
        .copied()
        .unwrap_or(SwarmCodecKind::FieldFrame);
    let locator_kind = declaration
        .accepted_locator_kinds()
        .iter()
        .next()
        .copied()
        .unwrap_or(SwarmLocatorKind::BitTorrentV1);
    let geometry_form = declaration
        .accepted_piece_geometry_forms()
        .iter()
        .next()
        .copied();
    let nonce_ticket_form = declaration
        .admitted_single_use_ticket_forms()
        .iter()
        .copied()
        .find(|f| {
            f.public_material_kind() == Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce)
        });
    SelectedDefaults {
        scheme_id,
        merkle_codec,
        swarm_codec,
        locator_kind,
        geometry_form,
        nonce_ticket_form,
    }
}

pub(super) fn make_stage_key(
    seed: [u8; 32],
    sequence: u64,
    issued_at_unix_millis: u64,
) -> Result<StageIdempotencyKey, SeedHostPortContractError> {
    let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
    correlation_id.copy_from_slice(&seed);
    if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        correlation_id[0] = 0x5A_u8;
    }
    let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage_identity_digest[..32].copy_from_slice(&seed);
    stage_identity_digest[32..40].copy_from_slice(&sequence.to_le_bytes());
    stage_identity_digest[40] = 0xB3_u8;
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis: issued_at_unix_millis.max(1_u64),
    })
    .map_err(|e| {
        SeedHostPortContractError::Boundary(SeedHostBoundaryError::IdempotencyPrimitive(e))
    })
}

pub(super) fn make_saga_run_key(
    seed: [u8; 32],
    sequence: u64,
    issued_at_unix_millis: u64,
) -> Result<StageIdempotencyKey, SeedHostPortContractError> {
    let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
    correlation_id.copy_from_slice(&seed);
    if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        correlation_id[0] = 0x5A_u8;
    }
    let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage_identity_digest[..32].copy_from_slice(&seed);
    stage_identity_digest[32..40].copy_from_slice(&sequence.to_le_bytes());
    stage_identity_digest[40] = 0xC7_u8;
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaRun,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis: issued_at_unix_millis.max(1_u64),
    })
    .map_err(|e| {
        SeedHostPortContractError::Boundary(SeedHostBoundaryError::IdempotencyPrimitive(e))
    })
}

pub(super) fn make_geometry(
    geom_form: PieceGeometryForm,
    total_bytes: u64,
) -> Result<PieceGeometryProduct, SeedHostPortContractError> {
    let ps = PieceSize::try_new(PieceSizeConstructorParams { bytes: 16_384 }).map_err(|e| {
        SeedHostPortContractError::Boundary(SeedHostBoundaryError::PieceGeometry(e))
    })?;
    let gs = PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: 16_384 }).map_err(
        |e| SeedHostPortContractError::Boundary(SeedHostBoundaryError::PieceGeometry(e)),
    )?;
    let extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: geom_form.counter_layout(),
        total_bytes: u128::from(total_bytes),
    })
    .map_err(|e| SeedHostPortContractError::Boundary(SeedHostBoundaryError::PieceGeometry(e)))?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size: ps,
        piece_group_size: gs,
        addressable_extent: extent,
    })
    .map_err(|e| SeedHostPortContractError::Boundary(SeedHostBoundaryError::PieceGeometry(e)))?;
    PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: geom_form,
        view: PieceGeometryView { geometry },
    })
    .map_err(|e| SeedHostPortContractError::Boundary(SeedHostBoundaryError::PieceGeometry(e)))
}

pub(super) fn make_root_only_locator(
    locator_kind: SwarmLocatorKind,
    scheme_id: CommitmentSchemeId,
    codec_kind: SwarmCodecKind,
    root: MerkleRoot,
    btih_fill: u8,
) -> Result<SwarmLocatorProduct, SeedHostPortContractError> {
    let (form, addressing) = match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            let btih = [btih_fill.max(1_u8); BTIH_V1_BYTE_LENGTH];
            let magnet_uri = format!("{MAGNET_BTIH_PREFIX}{}", encode_lowercase_hex(&btih));
            (
                SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id,
                    codec_kind,
                },
                SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView { btih, magnet_uri }),
            )
        }
        SwarmLocatorKind::MerkleStreamNative => (
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id,
                codec_kind,
            },
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        ),
    };
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form,
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::RootOnly { object_root: root },
            addressing,
        },
    })
    .map_err(|e| SeedHostPortContractError::Boundary(SeedHostBoundaryError::SwarmLocators(e)))
}

pub(super) fn make_optional_nonce_ticket_pair(
    form: Option<SingleUseFormDescriptor>,
    fill: u8,
) -> MakeOptionalNonceTicketPairReturn {
    let Some(desc) = form else {
        return Ok(OptionalNonceTicketPair {
            submitted: None,
            expected: None,
        });
    };
    let build_one = || -> Result<SeedHostSingleUseTicket, SeedHostPortContractError> {
        let bytes = vec![fill.max(1_u8); desc.declared_byte_length()];
        let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: desc,
            material: SingleUseMaterial::Public(bytes),
        })
        .map_err(|e| {
            SeedHostPortContractError::Boundary(SeedHostBoundaryError::SingleUseWrapper(e))
        })?;
        SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
            payload: SeedHostSingleUseTicketPayload::PresenceConfirmation(wrapper),
        })
        .map_err(|e| SeedHostPortContractError::Declaration(e.reason().clone()))
    };
    Ok(OptionalNonceTicketPair {
        submitted: Some(build_one()?),
        expected: Some(build_one()?),
    })
}

pub(super) fn make_quota(
    mode: SeedHostQuotaMode,
    max_bytes: Option<u64>,
) -> Result<SeedHostCapacityQuota, SeedHostPortContractError> {
    SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams { mode, max_bytes })
        .map_err(SeedHostPortContractError::Declaration)
}

pub(super) struct PinBuildParams<'a> {
    pub(super) defaults: &'a SelectedDefaults,
    pub(super) fixture: &'a SeedHostMerkleObjectFixture,
    pub(super) total_bytes: u64,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) single_use_ticket: Option<SeedHostSingleUseTicket>,
}

pub(super) fn build_ciphertext_pin_input(
    params: PinBuildParams<'_>,
) -> Result<SeedHostInput, SeedHostPortContractError> {
    let geom = match params.defaults.geometry_form {
        Some(gf) => Some(make_geometry(gf, params.total_bytes)?),
        None => None,
    };
    let req = SeedHostPinCustodyRequest::try_new(SeedHostPinCustodyRequestConstructorParams {
        object_role: SeedHostObjectRole::Ciphertext,
        target_root: params.fixture.target_root.clone(),
        deployment_id: None,
        parameter_set_digest: None,
        piece_geometry: geom,
        outboard: Some(params.fixture.outboard.clone()),
        verified_slices: params.fixture.verified_slices.clone(),
        holding_kind: params.holding_kind,
        seeding_directive: ObjectSeedingDirective::Seed,
        locators: params.locators,
        single_use_ticket: params.single_use_ticket,
    })
    .map_err(|e| SeedHostPortContractError::Declaration(e.reason().clone()))?;
    SeedHostInput::try_new(SeedHostInputConstructorParams {
        payload: SeedHostOperationPayload::PinCustody(req),
    })
    .map_err(|e| SeedHostPortContractError::Declaration(e.reason().clone()))
}

pub(super) fn build_stage_plan(
    defaults: &SelectedDefaults,
    operation: SeedHostOperationKind,
    object_role: Option<SeedHostObjectRole>,
    holding_kind: Option<SeedHostHoldingKind>,
    capacity_quota: SeedHostCapacityQuota,
    eviction_policy: SeedHostEvictionPolicy,
    requested_finality: Option<SeedHostFinalityMode>,
) -> Result<SeedHostPlanParams, SeedHostPortContractError> {
    SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
        operation,
        object_role,
        commitment_scheme_id: defaults.scheme_id,
        merkle_codec_kind: defaults.merkle_codec,
        swarm_codec_kind: defaults.swarm_codec,
        emitted_locator_kind: defaults.locator_kind,
        holding_kind,
        voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
        capacity_quota,
        eviction_policy,
        requested_finality,
        admits_crash_repetition: operation.is_irreversible(),
    })
    .map_err(SeedHostPortContractError::Declaration)
}

pub(super) async fn prepare_subject(
    subject_factory: &SharedSeedHostPortContractSubjectFactory,
    declaration: &SeedHostDeclaration,
    initial_unix_millis: u64,
    check: SeedHostPortContractCheck,
) -> Result<PreparedSeedHostContractSubject, SeedHostPortContractError> {
    subject_factory
        .prepare_port_contract_subject(
            PrepareSeedHostContractSubjectParams {
                declaration: declaration.clone(),
                initial_unix_millis,
            },
            PrepareSeedHostContractSubjectPayload,
        )
        .await
        .map_err(|err| SeedHostPortContractError::SubjectPreparation {
            check,
            source: Box::new(err),
        })
}

pub(super) async fn materialize_fixture(
    subject_factory: &SharedSeedHostPortContractSubjectFactory,
    check: SeedHostPortContractCheck,
    params: MaterializeMerkleFixtureParams,
    payload: MaterializeMerkleFixturePayload,
) -> Result<SeedHostMerkleObjectFixture, SeedHostPortContractError> {
    subject_factory
        .materialize_subject_merkle_fixture(params, payload)
        .await
        .map_err(|err| SeedHostPortContractError::MerkleFixture {
            check,
            source: Box::new(err),
        })
}

pub(super) async fn invoke_entry(
    entry_mode: SeedHostContractEntryMode,
    member_id: SeedHostIdentifier,
    handle: &SeedHostMemberHandle,
    plan_params: SeedHostPlanParams,
    idempotency_key: StageIdempotencyKey,
    envelope: SeedHostInvocationEnvelope,
) -> SeedHostPortReturn {
    match entry_mode {
        SeedHostContractEntryMode::FamilyCall => {
            let deps = SeedHostCallDeps {
                members: BTreeMap::from([(member_id, Arc::clone(handle))]),
            };
            call_seed_host(
                &deps,
                SeedHostCallParams {
                    identifier: member_id,
                    plan_params,
                },
                SeedHostCallPayload {
                    idempotency_key,
                    envelope,
                },
            )
            .await
        }
        SeedHostContractEntryMode::DirectPort => {
            handle
                .invoke(
                    SeedHostPortParams { plan_params },
                    SeedHostPortPayload {
                        idempotency_key,
                        lease_context: None,
                        envelope,
                    },
                )
                .await
        }
    }
}

pub(super) fn expect_ok_output(
    check: SeedHostPortContractCheck,
    operation: SeedHostOperationKind,
    result: SeedHostPortReturn,
) -> Result<SeedHostOutput, SeedHostPortContractError> {
    result.map_err(|err| SeedHostPortContractError::UnexpectedPortFailure {
        check,
        operation,
        source: Box::new(err),
    })
}

pub(super) fn expect_refusal_with_ticket(
    check: SeedHostPortContractCheck,
    operation: SeedHostOperationKind,
    result: SeedHostPortReturn,
    expected_disposition: SeedHostDisposition,
    expected_ticket: Option<SeedHostSingleUseTicket>,
) -> Result<(), SeedHostPortContractError> {
    let err = match result {
        Ok(_) => {
            return Err(SeedHostPortContractError::ExpectedRefusalMissing { check, operation });
        }
        Err(e) => e,
    };
    if err.disposition() != expected_disposition {
        return Err(
            SeedHostPortContractError::RefusalDispositionOrDetailMismatch {
                check,
                operation,
                expected_disposition,
                actual_disposition: err.disposition(),
            },
        );
    }
    if let Some(exp) = expected_ticket {
        let recovered = err.into_unconsumed_single_use_ticket();
        if recovered.as_ref() != Some(&exp) {
            return Err(SeedHostPortContractError::SingleUseTicketRecoveryMismatch {
                check,
                operation,
            });
        }
    }
    Ok(())
}
