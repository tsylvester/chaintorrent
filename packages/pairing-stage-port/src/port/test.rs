//! Unit tests proving closed-set `ALL`/`Ord` ordering, canonical spellings, `PairingOutputKind` projections, boundary admission, `dyn IPairingStagePort` object safety, `Send + Sync + 'static` bounds, and [`PairingPortValidationError`] `Display` and `Error::source` for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{SuiteChainFormsIdentifier, SuiteKdfIdentifier};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, SEC1_UNCOMPRESSED_POINT_TAG,
};
use protocol_products::key_commitment::{
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, HandshakeKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    MAX_SYNCED_RECIPIENT_SECRET_FORMS, PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingOutputSlot,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor,
    PairingStageDeclarationError, PairingStagePlanParamsConstructorParamsOverrides,
    RecipientDeliverySecretForm, SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides,
    build_pairing_stage_plan_params, build_synced_envelope_secret_slot_key,
};

use super::{
    CommitRevealBootstrapArtifact, IPairingStagePort, IssuedRootChallengeOutput,
    MlKem1024ChallengeCiphertextConstructorParamsOverrides,
    MlKem1024P384ChallengeCiphertextConstructorParamsOverrides, PairingBootstrapCommitmentArtifact,
    PairingExecutionMetadataOverrides, PairingOutputKind, PairingPortDomain,
    PairingPortValidationError, PairingStageCallFuture, PairingStageInput, PairingStageOutput,
    PairingStagePayload, PairingStagePortParams, PairingStagePortParamsOverrides,
    PairwiseKemChallengeCiphertext, PreparedReaderBootstrapOutput,
    ScannedQr512BootstrapArtifactConstructorParamsOverrides, SyncedReaderSecretsOutput,
    SyncedRecipientSecretEntry, build_ml_kem_1024_challenge_ciphertext,
    build_ml_kem_1024_p384_challenge_ciphertext, build_pairing_execution_metadata,
    build_pairing_stage_port_params, build_scanned_qr512_bootstrap_artifact,
    build_wrapped_secrets_output,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

struct StubPairingPort;

impl IPairingStagePort for StubPairingPort {
    fn invoke<'a>(
        &'a self,
        _params: PairingStagePortParams,
        _payload: PairingStagePayload,
    ) -> PairingStageCallFuture<'a> {
        Box::pin(async {
            Ok(PairingStageOutput::WrappedSecrets(
                build_wrapped_secrets_output(Default::default()),
            ))
        })
    }
}

fn assert_strictly_ascending_and_btreeset_roundtrip<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let collected: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: IW-05, XA-02, X33, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL slices on PairingPortDomain and PairingOutputKind, PairwiseKemChallengeCiphertext arms, and ordered port value objects sort in strictly ascending canonical Ord order matching BTreeSet iteration and declaration monotonicity.
/// Arrange: ALL slices for PairingPortDomain and PairingOutputKind plus ordered pairs across MlKem1024ChallengeCiphertext, MlKem1024P384ChallengeCiphertext, PairwiseKemChallengeCiphertext, ScannedQr512BootstrapArtifact, PairingExecutionMetadata, and PairingStagePortParams.
/// Act: compare adjacent pairs, collect reversed slices into BTreeSet, and check monotonic PairingOutputKind projections.
/// Assert: every ALL slice and field-differentiated pair is strictly ascending, BTreeSet reproduces ALL identically, and session_form/output_slot match declaration ALL slices.
#[test]
fn closed_sets_and_ordered_port_value_objects_follow_canonical_ord() {
    // Arrange
    let pure_low = build_ml_kem_1024_challenge_ciphertext(
        MlKem1024ChallengeCiphertextConstructorParamsOverrides {
            mlkem_ciphertext_ct: Some([0x10_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
        },
    );
    let pure_high = build_ml_kem_1024_challenge_ciphertext(
        MlKem1024ChallengeCiphertextConstructorParamsOverrides {
            mlkem_ciphertext_ct: Some([0x20_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
        },
    );
    let mut p384_low = [0x11_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    p384_low[0] = SEC1_UNCOMPRESSED_POINT_TAG;
    let mut p384_high = [0x22_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    p384_high[0] = SEC1_UNCOMPRESSED_POINT_TAG;
    let hybrid_low = build_ml_kem_1024_p384_challenge_ciphertext(
        MlKem1024P384ChallengeCiphertextConstructorParamsOverrides {
            mlkem_ciphertext_ct: Some([0x10_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
            p384_ephemeral_public_key_sec1: Some(p384_low),
        },
    );
    let hybrid_high = build_ml_kem_1024_p384_challenge_ciphertext(
        MlKem1024P384ChallengeCiphertextConstructorParamsOverrides {
            mlkem_ciphertext_ct: Some([0x10_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
            p384_ephemeral_public_key_sec1: Some(p384_high),
        },
    );
    let challenge_variants = [
        PairwiseKemChallengeCiphertext::PureMlKem1024(pure_low),
        PairwiseKemChallengeCiphertext::PureMlKem1024(pure_high),
        PairwiseKemChallengeCiphertext::HybridMlKem1024P384(hybrid_low),
        PairwiseKemChallengeCiphertext::HybridMlKem1024P384(hybrid_high),
    ];
    let qr_low = build_scanned_qr512_bootstrap_artifact(
        ScannedQr512BootstrapArtifactConstructorParamsOverrides {
            qr_commitment: Some([0x10_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );
    let qr_high = build_scanned_qr512_bootstrap_artifact(
        ScannedQr512BootstrapArtifactConstructorParamsOverrides {
            qr_commitment: Some([0x20_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );
    let key_low = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x01_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let key_high = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x02_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let meta_low = build_pairing_execution_metadata(PairingExecutionMetadataOverrides {
        execution_key: Some(key_low),
        observed_admission_settlement_tier: Some(SettlementTierIdentifier::Soft),
        replay_keying_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
        minimum_unspent_session_nonce: Some(1),
        requested_session_kdf: Some(SuiteKdfIdentifier::Kmac256),
    });
    let meta_high = build_pairing_execution_metadata(PairingExecutionMetadataOverrides {
        execution_key: Some(key_high),
        observed_admission_settlement_tier: Some(SettlementTierIdentifier::Soft),
        replay_keying_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
        minimum_unspent_session_nonce: Some(1),
        requested_session_kdf: Some(SuiteKdfIdentifier::Kmac256),
    });
    let params_low = build_pairing_stage_port_params(PairingStagePortParamsOverrides {
        plan_params: Some(build_pairing_stage_plan_params(
            PairingStagePlanParamsConstructorParamsOverrides {
                kem_suite: Some(PairingKemSuite::PureMlKem1024),
                ..Default::default()
            },
        )),
    });
    let params_high = build_pairing_stage_port_params(PairingStagePortParamsOverrides {
        plan_params: Some(build_pairing_stage_plan_params(
            PairingStagePlanParamsConstructorParamsOverrides {
                kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
                ..Default::default()
            },
        )),
    });

    // Act
    let projected_sessions: Vec<PairingSessionFormDescriptor> = PairingOutputKind::ALL
        .iter()
        .map(|k| k.session_form())
        .collect();
    let projected_slots: Vec<PairingOutputSlot> = PairingOutputKind::ALL
        .iter()
        .map(|k| k.output_slot())
        .collect();

    // Assert
    assert_strictly_ascending_and_btreeset_roundtrip(&PairingPortDomain::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&PairingOutputKind::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&challenge_variants);
    assert!(qr_low < qr_high);
    assert!(meta_low < meta_high);
    assert!(params_low < params_high);
    assert_eq!(
        projected_sessions.as_slice(),
        &PairingSessionFormDescriptor::ALL
    );
    assert_eq!(projected_slots.as_slice(), &PairingOutputSlot::ALL);
} // closed_sets_and_ordered_port_value_objects_follow_canonical_ord

/// Covers: IW-05, XA-02, BRANCH-IDENTIFIER-SPELLING, BRANCH-OUTPUT-KIND-PROJECTIONS, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: PairingPortDomain and PairingOutputKind map every variant to a distinct canonical lowercase snake-case spelling, round-trip through try_from_name and TryFrom<&str>, and project exact PairingSessionFormDescriptor and PairingOutputSlot values.
/// Arrange: ALL variants of PairingPortDomain and PairingOutputKind.
/// Act: evaluate name(), try_from_name(name), TryFrom<&str>::try_from(name), session_form(), and output_slot().
/// Assert: exact canonical spellings match with zero duplicates, all round-trips return Ok(variant), and PairingOutputKind projections match declared tuples.
#[test]
fn closed_identifiers_round_trip_spellings_and_project_output_kind_slots() {
    // Arrange
    let expected_domains = [
        (PairingPortDomain::Domain, "domain"),
        (PairingPortDomain::OutputKind, "output_kind"),
    ];
    let expected_output_kinds = [
        (
            PairingOutputKind::PreparedBootstrap,
            "prepared_bootstrap",
            PairingSessionFormDescriptor::ReaderBootstrapPrepare,
            PairingOutputSlot::PreparedReaderBootstrap,
        ),
        (
            PairingOutputKind::IssuedChallenge,
            "issued_challenge",
            PairingSessionFormDescriptor::RootChallengeEncapsulate,
            PairingOutputSlot::IssuedRootChallenge,
        ),
        (
            PairingOutputKind::WrappedSecrets,
            "wrapped_secrets",
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            PairingOutputSlot::WrappedSecretSyncEnvelope,
        ),
        (
            PairingOutputKind::SyncedSecrets,
            "synced_secrets",
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
            PairingOutputSlot::SyncedReaderSecrets,
        ),
    ];

    let mut seen_domain_names = BTreeSet::new();
    for (variant, expected_name) in expected_domains {
        // Act
        let actual_name = variant.name();
        let by_name = PairingPortDomain::try_from_name(expected_name);
        let by_try_from = PairingPortDomain::try_from(expected_name);

        // Assert
        assert_eq!(actual_name, expected_name, "{expected_name}");
        assert!(seen_domain_names.insert(actual_name), "{expected_name}");
        assert_eq!(by_name, Ok(variant), "{expected_name}");
        assert_eq!(by_try_from, Ok(variant), "{expected_name}");
    }

    let mut seen_kind_names = BTreeSet::new();
    for (variant, expected_name, expected_session, expected_slot) in expected_output_kinds {
        // Act
        let actual_name = variant.name();
        let by_name = PairingOutputKind::try_from_name(expected_name);
        let by_try_from = PairingOutputKind::try_from(expected_name);
        let actual_session = variant.session_form();
        let actual_slot = variant.output_slot();

        // Assert
        assert_eq!(actual_name, expected_name, "{expected_name}");
        assert!(seen_kind_names.insert(actual_name), "{expected_name}");
        assert_eq!(by_name, Ok(variant), "{expected_name}");
        assert_eq!(by_try_from, Ok(variant), "{expected_name}");
        assert_eq!(actual_session, expected_session, "{expected_name}");
        assert_eq!(actual_slot, expected_slot, "{expected_name}");
    }
} // closed_identifiers_round_trip_spellings_and_project_output_kind_slots

/// Covers: IW-05, XA-02, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> on PairingPortDomain and PairingOutputKind reject unrecognized spellings fail-closed with UnknownIdentifierName carrying the target domain.
/// Arrange: unknown spellings "unknown_domain" and "PreparedBootstrap" (wrong case).
/// Act: invoke try_from_name and TryFrom<&str> on PairingPortDomain and PairingOutputKind.
/// Assert: both return Err(PairingPortValidationError::UnknownIdentifierName { domain, unrecognized_name }).
#[test]
fn closed_identifiers_refuse_unknown_spellings_with_typed_domain() {
    // Arrange
    let bad_domain = "unknown_domain";
    let bad_output_kind = "PreparedBootstrap";

    // Act
    let domain_res = PairingPortDomain::try_from_name(bad_domain);
    let domain_try_from = PairingPortDomain::try_from(bad_domain);
    let kind_res = PairingOutputKind::try_from_name(bad_output_kind);
    let kind_try_from = PairingOutputKind::try_from(bad_output_kind);

    // Assert
    let expected_domain_err = Err(PairingPortValidationError::UnknownIdentifierName {
        domain: PairingPortDomain::Domain,
        unrecognized_name: bad_domain.to_owned(),
    });
    let expected_kind_err = Err(PairingPortValidationError::UnknownIdentifierName {
        domain: PairingPortDomain::OutputKind,
        unrecognized_name: bad_output_kind.to_owned(),
    });
    assert_eq!(domain_res, expected_domain_err);
    assert_eq!(domain_try_from, expected_domain_err);
    assert_eq!(kind_res, expected_kind_err);
    assert_eq!(kind_try_from, expected_kind_err);
} // closed_identifiers_refuse_unknown_spellings_with_typed_domain

/// Covers: IW-05, XA-02, X33, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-LOCAL
/// Contract: PairingPortValidationError formats secret-free Display text for every variant, delegates Error::source for Declaration and DeploymentIdentity, returns None for every local variant, and IPairingStagePort is dyn-compatible with Send + Sync + 'static carriers.
/// Arrange: all 22 PairingPortValidationError variants and a Box<dyn IPairingStagePort> trait object.
/// Act: check Send + Sync + 'static bounds, construct Box<dyn IPairingStagePort>, format every error via Display, and inspect Error::source() on every variant.
/// Assert: all types satisfy Send + Sync + 'static, Display produces non-empty secret-free messages naming relevant closed identifiers/bounds, upstream variants return Some(source) downcasting to the exact inner error, and all 20 local variants return None.
#[test]
fn port_trait_is_dyn_compatible_and_validation_error_display_and_source_match_contract() {
    // Arrange
    assert_send_sync_static::<PairingStagePayload>();
    assert_send_sync_static::<CommitRevealBootstrapArtifact>();
    assert_send_sync_static::<PairingBootstrapCommitmentArtifact>();
    assert_send_sync_static::<SyncedRecipientSecretEntry>();
    assert_send_sync_static::<PairingStageInput>();
    assert_send_sync_static::<PreparedReaderBootstrapOutput>();
    assert_send_sync_static::<IssuedRootChallengeOutput>();
    assert_send_sync_static::<SyncedReaderSecretsOutput>();
    assert_send_sync_static::<PairingStageOutput>();
    assert_send_sync_static::<PairingPortValidationError>();
    let dyn_port: Box<dyn IPairingStagePort> = Box::new(StubPairingPort);
    let _future_check: PairingStageCallFuture<'_> = dyn_port.invoke(
        build_pairing_stage_port_params(Default::default()),
        super::build_pairing_stage_payload(Default::default()),
    );

    let slot_a = build_synced_envelope_secret_slot_key(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat5),
            parameter_set_digest_bytes: Some([0x11_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );
    let slot_b = build_synced_envelope_secret_slot_key(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat3),
            parameter_set_digest_bytes: Some([0x22_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );
    let expected_token_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let wrong_token_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let decl_err = PairingPortValidationError::Declaration(
        PairingStageDeclarationError::ZeroParameterSetDigest,
    );
    let deploy_err = PairingPortValidationError::DeploymentIdentity(
        DeploymentIdentityError::ZeroParameterSetDigest,
    );
    let local_errors = [
        PairingPortValidationError::UnknownIdentifierName {
            domain: PairingPortDomain::OutputKind,
            unrecognized_name: "bogus".to_owned(),
        },
        PairingPortValidationError::ZeroMlKemChallengeCiphertext,
        PairingPortValidationError::InvalidHybridP384EphemeralPointTag {
            actual_tag: 0x02_u8,
        },
        PairingPortValidationError::ZeroHybridP384EphemeralCoordinate,
        PairingPortValidationError::ZeroBootstrapCommitmentBytes,
        PairingPortValidationError::InvalidCommitRevealTokenForm {
            expected_form: expected_token_form,
            actual_form: wrong_token_form,
        },
        PairingPortValidationError::EphemeralPublicKeySuiteMismatch {
            kem_suite: PairingKemSuite::PureMlKem1024,
            expected_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            actual_form: EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
        },
        PairingPortValidationError::NonPqOrHybridRootDeviceCommitment {
            actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        },
        PairingPortValidationError::ChallengeCiphertextSuiteMismatch {
            expected_suite: PairingKemSuite::PureMlKem1024,
            actual_suite: PairingKemSuite::HybridMlKem1024P384,
        },
        PairingPortValidationError::ZeroRootChallengeRandomness,
        PairingPortValidationError::InvalidPreEstablishedSessionKeyForm {
            actual_form: wrong_token_form,
        },
        PairingPortValidationError::IncompatibleOutputSasAndCommitRevealForms {
            sas_confirmation_form: PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
            commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
        },
        PairingPortValidationError::ZeroSasTranscriptDigest,
        PairingPortValidationError::PairwiseSyncEnvelopeSuiteMismatch {
            kem_suite: PairingKemSuite::PureMlKem1024,
            expected_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            actual_form: EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
        },
        PairingPortValidationError::EmptySyncedSecretSlots,
        PairingPortValidationError::SyncedSecretSlotCountExceedsMaximum {
            actual_count: 6,
            max_count: MAX_SYNCED_RECIPIENT_SECRET_FORMS,
        },
        PairingPortValidationError::PrincipalChainFormMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        PairingPortValidationError::IncompatibleSyncedSecretCredentialForm {
            secret_form: RecipientDeliverySecretForm::ModuleLweCat5,
            credential_form: CredentialForm::C12MpCat3Asset,
        },
        PairingPortValidationError::SyncedSecretDisallowedOnChain {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            secret_form: RecipientDeliverySecretForm::ElGamalBn254,
            capability_choice: AlgebraicCapabilityChoice::Bn254,
        },
        PairingPortValidationError::SyncedSecretSlotKeyMismatch {
            map_key: Box::new(slot_a),
            entry_key: Box::new(slot_b),
        },
    ];

    // Act
    let decl_display = format!("{decl_err}");
    let deploy_display = format!("{deploy_err}");
    let decl_source = decl_err
        .source()
        .and_then(|s| s.downcast_ref::<PairingStageDeclarationError>());
    let deploy_source = deploy_err
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());

    // Assert
    assert!(!decl_display.is_empty());
    assert!(!deploy_display.is_empty());
    assert_eq!(
        decl_source,
        Some(&PairingStageDeclarationError::ZeroParameterSetDigest)
    );
    assert_eq!(
        deploy_source,
        Some(&DeploymentIdentityError::ZeroParameterSetDigest)
    );
    for err in &local_errors {
        let rendered = format!("{err}");
        assert!(!rendered.is_empty());
        assert!(err.source().is_none());
    }
    assert!(format!("{}", local_errors[0]).contains("output_kind"));
    assert!(format!("{}", local_errors[0]).contains("bogus"));
    assert!(format!("{}", local_errors[15]).contains("6"));
    assert!(format!("{}", local_errors[15]).contains("5"));
} // port_trait_is_dyn_compatible_and_validation_error_display_and_source_match_contract
