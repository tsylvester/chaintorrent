//! Public collaborator bundles, runtime configuration, `KdfRecoveryBundleUnsealer`, constructor records, and [`AccountLifecycleStage`] for [`super`].

use std::collections::BTreeMap;
use std::fmt;

use at_rest_cipher_port::call::{AtRestCipherCallDeps, AtRestCipherCallParams};
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_forms_port::call::ChainFormsCallDeps;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::quorum_view::{ReadQuorumViewDeps, ReadQuorumViewParams};
use clock_port::call::{CallClockDeps, CallClockParams};
use custody_port::call::CustodyCallDeps;
use custody_port::declaration::CustodyIdentifier;
use custody_port::reconcile::{
    CustodyReconcileDeps, CustodyReconcileParams, CustodyReconcilePayload,
};
use entropy_port::call::EntropyCallDeps;
use envelope_port::call::{EnvelopeCallDeps, EnvelopeCallParams};
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use identity_port::call::IdentityCallDeps;
use identity_port::declaration::IdentityCallParams;
use identity_stage_port::declaration::IdentityStageMemberDeclaration;
use kdf_port::call::KdfCallDeps;
use pairing_stage_port::call::{PairingStageCallDeps, PairingStageCallParams};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};
use protocol_products::key_commitment::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment,
};
use signature_port::call::SignatureCallDeps;
use submission_port::call::SubmissionCallParams;
use submission_port::declaration::SubmissionIdentifier;
use submission_port::reconcile::{
    SharedSubmissionPort, SubmissionReconcileDeps, SubmissionReconcileParams,
    SubmissionReconcilePayload,
};
use wallet_port::call::{WalletCallDeps, WalletCallParams};

use crate::backup_policy::BackupProfileMode;
use crate::error::IdentityLifecycleError;
use crate::settings::IdentityStageSettings;

/// Owned `'static` submission member map keeping [`AccountLifecycleStage`] `'static` while materializing stack-borrowed [`submission_port::call::SubmissionCallDeps`] per invocation.
pub type OwnedSubmissionMemberMap = BTreeMap<SubmissionIdentifier, SharedSubmissionPort>;

/// `IRecoveryBundleUnsealer` bridge delegating [`crate::backup_policy::IRecoveryBundleUnsealer::unseal`] directly to [`crate::recovery_bundle::unseal_recovery_bundle`] over [`KdfCallDeps`] (`IW-05@v3`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05@v3, BRANCH-UNSEALER-DELEGATE, BRANCH-STAGE-ACCESSORS-AND-DEBUG-SECRET-FREE
/// // Contract: KdfRecoveryBundleUnsealer wraps KdfCallDeps, formats secret-free Debug output, and implements Send + Sync + IRecoveryBundleUnsealer.
/// // Arrange: a KdfCallDeps table registering Kmac256Kdf under KdfIdentifier::Kmac256.
/// // Act: construct KdfRecoveryBundleUnsealer, format Debug, and assert Send + Sync + IRecoveryBundleUnsealer bounds.
/// // Assert: Debug text names KdfRecoveryBundleUnsealer and Kmac256 without exposing secret bytes.
/// use std::collections::BTreeMap;
/// use concrete_identity_stage::backup_policy::IRecoveryBundleUnsealer;
/// use concrete_identity_stage::concrete::KdfRecoveryBundleUnsealer;
/// use concrete_kdf_kmac256::concrete::{Kmac256Kdf, Kmac256KdfConstructorParams};
/// use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
/// use kdf_port::call::KdfCallDeps;
/// use kdf_port::declaration::KdfIdentifier;
///
/// fn assert_unsealer_bounds<T: IRecoveryBundleUnsealer + Send + Sync + 'static>() {}
///
/// // Arrange
/// let settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
///     document: serde_json::Value::Object(serde_json::Map::new()),
/// })?;
/// let kmac = Kmac256Kdf::try_new(Kmac256KdfConstructorParams {
///     member: KdfIdentifier::Kmac256,
///     settings,
/// })?;
/// let mut members = BTreeMap::new();
/// members.insert(KdfIdentifier::Kmac256, kmac.into_port_handle());
///
/// // Act
/// let unsealer = KdfRecoveryBundleUnsealer {
///     kdf: KdfCallDeps { members },
/// };
/// let debug_text = format!("{unsealer:?}");
/// assert_unsealer_bounds::<KdfRecoveryBundleUnsealer>();
///
/// // Assert
/// assert!(debug_text.contains("KdfRecoveryBundleUnsealer"));
/// assert!(debug_text.contains("kmac256"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct KdfRecoveryBundleUnsealer {
    /// Wired `kdf-port` collaborator handle invoked by `unseal_recovery_bundle`.
    pub kdf: KdfCallDeps,
}

impl fmt::Debug for KdfRecoveryBundleUnsealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KdfRecoveryBundleUnsealer")
            .field("kdf", &self.kdf)
            .finish()
    }
}

/// Move-only (`!Clone`, `!Copy`) post-fold collaborator bundle wired into [`AccountLifecycleStage`], exposing secret-free metadata-only [`fmt::Debug`] (`IW-01@v3`–`IW-07@v3`, `EC-04@v3`, `LC-13@v3`, `X33@v3`, `XA-03@v4`).
pub struct AccountLifecycleDeps {
    /// Wired `entropy-port` call table.
    pub entropy: EntropyCallDeps,
    /// Wired `clock-port` call table for synchronous `read_clock` timestamps.
    pub clock: CallClockDeps,
    /// Wired `idempotency-store-port` call table for stage leases and settled outcomes.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Wired `at-rest-cipher-port` call table for custody-secret wrapping.
    pub at_rest_cipher: AtRestCipherCallDeps,
    /// Wired `hashing-port` call table.
    pub hashing: HashingCallDeps,
    /// Wired `kdf-port` call table.
    pub kdf: KdfCallDeps,
    /// Wired `signature-port` call table.
    pub signature: SignatureCallDeps,
    /// Wired `chain-forms-port` call table.
    pub chain_forms: ChainFormsCallDeps,
    /// Wired `envelope-port` call table.
    pub envelope: EnvelopeCallDeps,
    /// Wired `chain-port/quorum_view` call table for 2-of-3 `XA-06` reads and `τ_soft` freshness.
    pub quorum_view: ReadQuorumViewDeps,
    /// Wired `custody-port` call table.
    pub custody: CustodyCallDeps,
    /// Wired `pairing-stage-port` call table for `Q17g` pairing coordination.
    pub pairing_stage: PairingStageCallDeps,
    /// Wired `wallet-port` call table for optional external-wallet signing.
    pub wallet: WalletCallDeps,
    /// Wired `identity-port` call table for publisher/DID authority validation.
    pub identity: IdentityCallDeps,
    /// Owned `'static` submission member map materialized into stack-borrowed `SubmissionCallDeps<'_>` per call.
    pub submission_members: OwnedSubmissionMemberMap,
    /// Optional `custody-port/reconcile` collaborator bundle for `ResumeByKey` and crash-resume ceremonies.
    pub custody_reconcile: Option<CustodyReconcileDeps>,
    /// Optional `submission-port/reconcile` collaborator bundle for intent-bearing `ResumeByKey` reconciliation.
    pub submission_reconcile: Option<SubmissionReconcileDeps>,
}

impl fmt::Debug for AccountLifecycleDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let submission_ids: Vec<&'static str> =
            self.submission_members.keys().map(|id| id.name()).collect();
        f.debug_struct("AccountLifecycleDeps")
            .field("entropy", &self.entropy)
            .field("clock", &self.clock)
            .field("idempotency_store", &self.idempotency_store)
            .field("at_rest_cipher", &self.at_rest_cipher)
            .field("hashing", &self.hashing)
            .field("kdf", &self.kdf)
            .field("signature", &self.signature)
            .field("chain_forms", &self.chain_forms)
            .field("envelope", &self.envelope)
            .field("quorum_view", &self.quorum_view)
            .field("custody", &self.custody)
            .field("pairing_stage", &self.pairing_stage)
            .field("wallet", &self.wallet)
            .field("identity", &self.identity)
            .field("submission_members", &submission_ids)
            .field("has_custody_reconcile", &self.custody_reconcile.is_some())
            .field(
                "has_submission_reconcile",
                &self.submission_reconcile.is_some(),
            )
            .finish()
    }
}

/// Non-secret metadata defaults used strictly when `ResumeByKey` replays a data-only settled `OutputProducts` outcome without re-receiving moved `Fresh` inputs (`XA-03@v4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountLifecycleResumeDefaults {
    /// Non-secret account principal identifier.
    pub principal: PrincipalId,
    /// Non-secret distinct successor principal identifier for `RotateAuthority` replay.
    pub successor_principal: PrincipalId,
    /// Non-secret handshake key commitment.
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Non-secret `ML-DSA-87` post-quantum key commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// Non-secret DID document anchor.
    pub did_document_anchor: DidDocumentAnchor,
    /// Non-secret recipient envelope public key product.
    pub envelope_public_key: EnvelopePublicKeyProduct,
    /// Non-secret `Q17g` pairwise sync envelope product.
    pub pairwise_envelope: EnvelopeProduct,
    /// Non-secret preserved parameter-set digest.
    pub parameter_set: ParameterSetDigest,
    /// Non-secret preserved compatibility suite identifier.
    pub suite: CompatibilitySuiteId,
    /// Non-secret preserved deployment identifier.
    pub deployment: DeploymentId,
}

/// Post-fold runtime execution configuration injected once at [`AccountLifecycleStage`] construction time (`IW-01@v3`–`IW-07@v3`, `EC-04@v3`, `LC-13@v3`, `X33@v3`, `XA-03@v4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountLifecycleRuntimeConfig {
    /// Profile operating mode enforcing `SI-20` `CacheOnly` vs `FullNetworked` isolation.
    pub profile_mode: BackupProfileMode,
    /// Enclosing `IdempotencyScopeKind::SagaRun` attribution key.
    pub run_key: StageIdempotencyKey,
    /// Fold-admitted synchronous `clock-port` read parameters (`WallClockSample`).
    pub clock_read_params: CallClockParams,
    /// Holder-scoped `idempotency-store-port` call parameters admitting `StageLeasesAndOutcomes` and `AcquireStageLease`/`ResumeStageByKey`/`SettleStageOutcome`.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Selected `hashing-port` member identifier.
    pub hashing_identifier: HashingIdentifier,
    /// Selected `chain-forms-port` member identifier.
    pub chain_forms_identifier: ChainFormsIdentifier,
    /// Selected `custody-port` member identifier.
    pub custody_identifier: CustodyIdentifier,
    /// Optional fold-admitted `at-rest-cipher-port` call template.
    pub at_rest_cipher_params: Option<AtRestCipherCallParams>,
    /// Optional fold-admitted `envelope-port` call template.
    pub envelope_params: Option<EnvelopeCallParams>,
    /// Optional fold-admitted `pairing-stage-port` call template.
    pub pairing_stage_params: Option<PairingStageCallParams>,
    /// Optional fold-admitted `wallet-port` call template.
    pub wallet_params: Option<WalletCallParams>,
    /// Optional fold-admitted `identity-port` call template.
    pub identity_params: Option<IdentityCallParams>,
    /// Optional fold-admitted `submission-port` call template.
    pub submission_params: Option<SubmissionCallParams>,
    /// Optional fold-admitted `chain-port/quorum_view` call template.
    pub quorum_view_params: Option<ReadQuorumViewParams>,
    /// Optional `custody-port/reconcile` configuration template for `ResumeByKey`.
    pub custody_reconcile_config: Option<(CustodyReconcileParams, CustodyReconcilePayload)>,
    /// Optional `submission-port/reconcile` configuration template for `ResumeByKey`.
    pub submission_reconcile_config:
        Option<(SubmissionReconcileParams, SubmissionReconcilePayload)>,
    /// Non-secret metadata defaults for `ResumeByKey` settled `OutputProducts` replay.
    pub resume_defaults: AccountLifecycleResumeDefaults,
}

/// Move-only (`!Clone`, `!Copy`) constructor parameters for [`AccountLifecycleStage::try_new`] with secret-free [`fmt::Debug`].
pub struct AccountLifecycleConstructorParams {
    /// Validated `concrete-identity-stage` settings.
    pub settings: IdentityStageSettings,
    /// Post-fold runtime execution configuration.
    pub runtime_config: AccountLifecycleRuntimeConfig,
    /// Wired collaborator tables.
    pub deps: AccountLifecycleDeps,
}

impl fmt::Debug for AccountLifecycleConstructorParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountLifecycleConstructorParams")
            .field("settings", &self.settings)
            .field("runtime_config", &self.runtime_config)
            .field("deps", &self.deps)
            .finish()
    }
}

/// Direct two-arm constructor return alias for [`AccountLifecycleStage::try_new`].
pub type AccountLifecycleConstructReturn = Result<AccountLifecycleStage, IdentityLifecycleError>;

/// `'static` `Send + Sync` concrete implementing [`identity_stage_port::port::IIdentityStagePort`] for `IdentityStageIdentifier::AccountLifecycle` across all `11` operations and `IW-05` recovery ceremonies.
///
/// # Examples
///
/// ```
/// // Covers: IW-01@v3, IW-04@v3, IW-05@v3, XA-03@v4, XA-04, BRANCH-NEW-VALID, BRANCH-STAGE-ACCESSORS-AND-DEBUG-SECRET-FREE
/// // Contract: AccountLifecycleStage::try_new validates SagaRun attribution, read-only clock registration, and idempotency-store authority, seals validated settings/declaration/runtime_config, and exposes secret-free Debug.
/// // Arrange: validated IdentityStageSettings, AccountLifecycleRuntimeConfig (SagaRun, WallClockSample, StageLeasesAndOutcomes), and AccountLifecycleDeps wired with clock/store/custody/entropy/chain substitutes.
/// // Act: construct AccountLifecycleStage::try_new, query settings()/declaration()/runtime_config(), and format Debug.
/// // Assert: construction succeeds with AccountLifecycle declaration, FullNetworked mode, and secret-free Debug output.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use at_rest_cipher_port::call::AtRestCipherCallDeps;
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
///     build_stage_idempotency_key,
/// };
/// use chain_forms_port::call::ChainFormsCallDeps;
/// use chain_port::call::{
///     ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
///     ChainEndpointOrdinalConstructorParams, ChainRegisteredEndpoint,
///     ChainRegisteredEndpointConstructorParams, PRIMARY_CHAIN_ENDPOINT_INDEX,
/// };
/// use chain_port::declaration::{
///     ChainMemberDeclarationOverrides, build_chain_member_declaration,
/// };
/// use chain_port::port_substitute::{ChainPortSubstituteOverrides, build_chain_port_substitute};
/// use chain_port::quorum_view::ReadQuorumViewDeps;
/// use clock_port::call::{CallClockDeps, CallClockParams, WiredClockMember};
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
///     ClockStagePlanParams, build_clock_declaration,
/// };
/// use clock_port::port_substitute::{
///     ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
/// };
/// use concrete_identity_stage::backup_policy::BackupProfileMode;
/// use concrete_identity_stage::concrete::{
///     AccountLifecycleConstructorParams, AccountLifecycleDeps, AccountLifecycleResumeDefaults,
///     AccountLifecycleRuntimeConfig, AccountLifecycleStage,
/// };
/// use concrete_identity_stage::settings::IdentityStageSettings;
/// use custody_port::call::CustodyCallDeps;
/// use custody_port::declaration::CustodyIdentifier;
/// use entropy_port::call::EntropyCallDeps;
/// use envelope_port::call::EnvelopeCallDeps;
/// use hashing_port::call::HashingCallDeps;
/// use hashing_port::declaration::HashingIdentifier;
/// use idempotency_store_port::call::{
///     IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
///     build_idempotency_store_declaration,
/// };
/// use idempotency_store_port::port_substitute::{
///     IdempotencyStorePortSubstituteConstructorParamsOverrides,
///     build_idempotency_store_port_substitute,
/// };
/// use identity_port::call::IdentityCallDeps;
/// use identity_stage_port::declaration::IdentityStageIdentifier;
/// use kdf_port::call::KdfCallDeps;
/// use pairing_stage_port::call::PairingStageCallDeps;
/// use protocol_products::deployment_identity::{
///     CompatibilitySuiteIdConstructorParamsOverrides, DeploymentIdConstructorParamsOverrides,
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
///     ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
///     PrincipalIdFormDescriptor, PrincipalIdView, build_compatibility_suite_id,
///     build_deployment_id, build_evm_bytes20_principal_view, build_parameter_set_digest,
///     build_principal_id,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
///     EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
///     build_envelope_product, build_envelope_public_key_product,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorConstructorParamsOverrides, HandshakeKeyCommitmentConstructorParamsOverrides,
///     PqKeyCommitmentConstructorParamsOverrides, build_did_document_anchor,
///     build_handshake_key_commitment, build_pq_key_commitment,
/// };
/// use signature_port::call::SignatureCallDeps;
/// use wallet_port::call::WalletCallDeps;
///
/// // Arrange
/// let make_clock = || {
///     let sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides::default());
///     let mut members = BTreeMap::new();
///     members.insert(
///         ClockIdentifier::OsClock,
///         WiredClockMember {
///             declaration: build_clock_declaration(ClockDeclarationOverrides {
///                 granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
///                 accepted_request_forms: Some(BTreeSet::from([
///                     ClockRequestForm::WallClockSample,
///                     ClockRequestForm::MonotonicSample,
///                 ])),
///                 ..ClockDeclarationOverrides::default()
///             }),
///             port: Box::new(sub),
///         },
///     );
///     CallClockDeps { members }
/// };
/// let store_sub = build_idempotency_store_port_substitute(
///     IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
/// );
/// let mut store_members = BTreeMap::new();
/// store_members.insert(
///     IdempotencyStoreIdentifier::Redb,
///     IdempotencyStoreRegisteredMember {
///         declaration: build_idempotency_store_declaration(Default::default()),
///         port: Arc::new(store_sub),
///     },
/// );
/// let chain_endpoint = ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
///     endpoint_ordinal: ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams {
///         ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX,
///     })?,
///     declaration: build_chain_member_declaration(ChainMemberDeclarationOverrides::default()),
///     port: Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides::default())),
/// })?;
/// let store_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: String::from("stage.identity.doctest"),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: 30_000,
///         retention_duration_millis: 300_000,
///     })?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
///     additional_operations: BTreeSet::from([
///         IdempotencyStoreOperationKind::ResumeStageByKey,
///         IdempotencyStoreOperationKind::SettleStageOutcome,
///     ]),
/// });
/// let params = AccountLifecycleConstructorParams {
///     settings: IdentityStageSettings::defaults(),
///     runtime_config: AccountLifecycleRuntimeConfig {
///         profile_mode: BackupProfileMode::FullNetworked,
///         run_key: build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
///             scope_kind: Some(IdempotencyScopeKind::SagaRun),
///             ..StageIdempotencyKeyConstructorParamsOverrides::default()
///         }),
///         clock_read_params: CallClockParams {
///             identifier: ClockIdentifier::OsClock,
///             plan_params: ClockStagePlanParams {
///                 required_authority_scope: ClockAuthorityScope::WallClockReadOnly,
///                 requested_form: ClockRequestForm::WallClockSample,
///             },
///         },
///         idempotency_store_params: IdempotencyStoreCallParams {
///             identifier: IdempotencyStoreIdentifier::Redb,
///             plan_params: store_plan,
///         },
///         hashing_identifier: HashingIdentifier::CtMerkle,
///         chain_forms_identifier: chain_forms_port::declaration::ChainFormsIdentifier::Evm,
///         custody_identifier: CustodyIdentifier::Keyring,
///         at_rest_cipher_params: None,
///         envelope_params: None,
///         pairing_stage_params: None,
///         wallet_params: None,
///         identity_params: None,
///         submission_params: None,
///         quorum_view_params: None,
///         custody_reconcile_config: None,
///         submission_reconcile_config: None,
///         resume_defaults: AccountLifecycleResumeDefaults {
///             principal: build_principal_id(PrincipalIdConstructorParamsOverrides::default()),
///             successor_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
///                 form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
///                 view: Some(PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(
///                     EvmBytes20PrincipalViewOverrides {
///                         bytes: Some([0x77_u8; EVM_PRINCIPAL_ID_BYTES]),
///                     },
///                 ))),
///             }),
///             handshake_key_commitment: build_handshake_key_commitment(
///                 HandshakeKeyCommitmentConstructorParamsOverrides::default(),
///             ),
///             pq_key_commitment: build_pq_key_commitment(
///                 PqKeyCommitmentConstructorParamsOverrides::default(),
///             ),
///             did_document_anchor: build_did_document_anchor(
///                 DidDocumentAnchorConstructorParamsOverrides::default(),
///             ),
///             envelope_public_key: build_envelope_public_key_product(
///                 EnvelopePublicKeyProductConstructorParamsOverrides {
///                     form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
///                     view: None,
///                 },
///             ),
///             pairwise_envelope: build_envelope_product(EnvelopeProductConstructorParamsOverrides {
///                 form_descriptor: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
///                 view: None,
///             }),
///             parameter_set: build_parameter_set_digest(
///                 ParameterSetDigestConstructorParamsOverrides::default(),
///             ),
///             suite: build_compatibility_suite_id(
///                 CompatibilitySuiteIdConstructorParamsOverrides::default(),
///             ),
///             deployment: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
///         },
///     },
///     deps: AccountLifecycleDeps {
///         entropy: EntropyCallDeps { members: BTreeMap::new() },
///         clock: make_clock(),
///         idempotency_store: IdempotencyStoreCallDeps { members: store_members },
///         at_rest_cipher: AtRestCipherCallDeps { members: BTreeMap::new() },
///         hashing: HashingCallDeps { members: BTreeMap::new() },
///         kdf: KdfCallDeps { members: BTreeMap::new() },
///         signature: SignatureCallDeps { members: BTreeMap::new() },
///         chain_forms: ChainFormsCallDeps { members: BTreeMap::new() },
///         envelope: EnvelopeCallDeps { members: BTreeMap::new() },
///         quorum_view: ReadQuorumViewDeps {
///             chain_deps: ChainCallDeps::try_new(ChainCallDepsConstructorParams {
///                 endpoints: vec![chain_endpoint],
///             })?,
///             clock_deps: make_clock(),
///         },
///         custody: CustodyCallDeps { members: BTreeMap::new() },
///         pairing_stage: PairingStageCallDeps { members: BTreeMap::new() },
///         wallet: WalletCallDeps { members: BTreeMap::new() },
///         identity: IdentityCallDeps { members: BTreeMap::new() },
///         submission_members: BTreeMap::new(),
///         custody_reconcile: None,
///         submission_reconcile: None,
///     },
/// };
///
/// // Act
/// let stage = AccountLifecycleStage::try_new(params)?;
/// let debug_text = format!("{stage:?}");
///
/// // Assert
/// assert_eq!(stage.declaration().identifier(), IdentityStageIdentifier::AccountLifecycle);
/// assert_eq!(stage.settings().member_identifier(), IdentityStageIdentifier::AccountLifecycle);
/// assert_eq!(stage.runtime_config().profile_mode, BackupProfileMode::FullNetworked);
/// assert!(debug_text.contains("AccountLifecycleStage"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AccountLifecycleStage {
    pub(super) settings: IdentityStageSettings,
    pub(super) declaration: IdentityStageMemberDeclaration,
    pub(super) runtime_config: AccountLifecycleRuntimeConfig,
    pub(super) deps: AccountLifecycleDeps,
}

impl fmt::Debug for AccountLifecycleStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountLifecycleStage")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("runtime_config", &self.runtime_config)
            .field("deps", &self.deps)
            .finish()
    }
}
