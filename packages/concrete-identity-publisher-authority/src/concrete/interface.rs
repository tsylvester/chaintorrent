//! Domain-separation tags, collaborator bundle, construction parameters, payload, return/constructor aliases, and [`PublisherAuthorityIdentityConcrete`] struct for [`super`].

use chain_forms_port::call::ChainFormsCallDeps;
use chain_port::call::{ChainCallDeps, ChainEndpointOrdinal};
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use identity_port::declaration::IdentityMemberDeclaration;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;

use crate::error::PublisherAuthorityIdentityError;
use crate::settings::PublisherAuthorityIdentitySettings;

/// `20`-byte ASCII domain-separation tag isolating RFC 8785 JCS DID-document `bytes64` anchor digests through `hashing-port/call` (`IW-03@v3`, `S42@v3`, `CR-02@v4`).
pub const DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG: &[u8] = b"CT-DID-JCS-ANCHOR-V1";

/// `28`-byte ASCII domain-separation tag isolating `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` JWK thumbprint verification over canonical `{"alg":...,"kty":"AKP","pub":...}` bytes with `"priv"` strictly forbidden (`IW-03@v3`, `S42@v3`, `CR-02@v4`).
pub const RFC9964_AKP_THUMBPRINT_DOMAIN_TAG: &[u8] = b"CT-RFC9964-AKP-THUMBPRINT-V1";

/// `24`-byte ASCII domain-separation tag isolating recipient-delivery `EnvelopePublicKeyProduct` `bytes64` digests through `hashing-port/call` (`IW-01@v3`, `CR-02@v4`).
pub const ENVELOPE_PUBLIC_KEY_DIGEST_DOMAIN_TAG: &[u8] = b"CT-ENVELOPE-PK-DIGEST-V1";

/// `24`-byte ASCII domain-separation context binding `SignatureLayerRole::PqAnchorRotationAndMigration` `ML-DSA-87` self-signature verification inside `NonEmptyDomainContextBounds` (`1..=255`, `IW-03@v3`, `CR-03@v4`).
pub const PQ_ROTATION_SIGNATURE_CONTEXT: &[u8] = b"CT-PQ-ANCHOR-ROTATION-V1";

/// Narrow collaborator bundle holding strictly the four declared inner family-call dependency tables invoked by [`PublisherAuthorityIdentityConcrete`] (`IW-01@v3`, `IW-03@v3`, `PC-01@v3`, `S42@v3`, `CR-02@v4`, `CR-03@v4`, `CR-09@v4`, `LC-13@v4`).
///
/// Formats deterministically via metadata-only [`std::fmt::Debug`] without touching secret material or requiring concrete handles (`XA-04`).
#[derive(Clone)]
pub struct PublisherAuthorityIdentityDeps {
    /// Inner `hashing-port` family-call dependency table for `PostQuantumCategory5` `bytes64` digests.
    pub hashing_call_deps: HashingCallDeps,
    /// Inner `signature-port` family-call dependency table for Day-1 `ML-DSA-87` rotation self-signature verification.
    pub signature_call_deps: SignatureCallDeps,
    /// Inner `chain-forms-port` family-call dependency table for `Evm` and `Pq` canonical principal and recipient-PoP checks.
    pub chain_forms_call_deps: ChainFormsCallDeps,
    /// Inner `chain-port` family-call dependency table for read-only `Base` and `Chain_PQ` explicit-publisher authority checks.
    pub chain_call_deps: ChainCallDeps,
}

/// Construction parameters selecting the inner `hashing-port`, `signature-port`, and `chain-port` member coordinates for [`PublisherAuthorityIdentityConcrete::try_new`] (`IW-03@v3`, `PC-01@v3`, `CR-02@v4`, `CR-03@v4`, `LC-13@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentityConcreteParams {
    /// Selected `hashing-port` member identifier providing `PostQuantumCategory5` `bytes64` digests (e.g. `HashingIdentifier::CtMerkle`).
    pub hashing_identifier: HashingIdentifier,
    /// Selected `signature-port` member identifier providing `SignatureSchemeId::MlDsa87` verification for `RotationGuardedMlDsa87` self-signatures.
    pub ml_dsa_87_signature_identifier: SignatureIdentifier,
    /// Configured zero-based read-only endpoint ordinal on `chain-port/call` (e.g. `PRIMARY_CHAIN_ENDPOINT_INDEX`).
    pub chain_endpoint_ordinal: ChainEndpointOrdinal,
    /// Minimum settlement finality tier bounding read-only on-chain authority lookups.
    pub minimum_chain_settlement_tier: SettlementTierIdentifier,
}

/// Construction payload binding [`PublisherAuthorityIdentityConcrete::try_new`] to pre-fold admitted zero-setting configuration from [`crate::settings`] (`PC-01@v3`, `S42@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentityConcretePayload {
    /// Pre-fold admitted zero-setting configuration token for `IdentityIdentifier::PublisherAuthority`.
    pub settings: PublisherAuthorityIdentitySettings,
}

/// Direct two-arm construction return type for [`PublisherAuthorityIdentityConcrete::try_new`].
pub type PublisherAuthorityIdentityConcreteReturn =
    Result<PublisherAuthorityIdentityConcrete, PublisherAuthorityIdentityError>;

/// Standalone constructor function-pointer signature implemented by [`PublisherAuthorityIdentityConcrete::try_new`].
pub type PublisherAuthorityIdentityConcreteNewFn = fn(
    PublisherAuthorityIdentityDeps,
    PublisherAuthorityIdentityConcreteParams,
    PublisherAuthorityIdentityConcretePayload,
) -> PublisherAuthorityIdentityConcreteReturn;

/// In-process `Send + Sync + 'static` [`identity_port::port::IIdentityPort`] concrete for `IdentityIdentifier::PublisherAuthority` (`ExplicitPublisher`, `NonIrreversible`, `Evm` and `ChainPq`, `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` thumbprint with `priv` forbidden, and `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID anchors).
///
/// # Examples
///
/// ```
/// // Covers: IW-01@v3, IW-03@v3, PC-01@v3, S42@v3, CR-02@v4, CR-03@v4, CR-09@v4, LC-13@v4, XA-04, BRANCH-CONCRETE-NEW-UNREGISTERED-INNER-DEPENDENCY, BRANCH-CONCRETE-NEW-ADMITTED-AND-INSPECTORS
/// // Contract: PublisherAuthorityIdentityConcrete::try_new refuses incomplete inner-family wiring with PreEffectFailure, admits complete inner-family wiring, exposes declaration()/params(), and renders secret-free Debug.
/// // Arrange: empty HashingCallDeps (incomplete) and complete inner family deps wired over CtMerkle, MlDsa87, Evm/Pq chain-forms, and Base/ChainPq ChainPortSubstitute endpoints alongside admitted PublisherAuthorityIdentitySettings.
/// // Act: call PublisherAuthorityIdentityConcrete::try_new on incomplete and complete deps, then query declaration(), params(), and Debug formatting.
/// // Assert: incomplete deps fail with PreEffectFailure + SelectAdmittedIdentityMember, complete deps succeed with PublisherAuthority/ExplicitPublisher declaration, params() matches input, and Debug omits secret material.
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
///
/// use chain_forms_port::call::ChainFormsCallDeps;
/// use chain_forms_port::declaration::ChainFormsIdentifier;
/// use chain_forms_port::port::{
///     AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
///     DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
///     EncodeStatementTranscriptParams, EncodeStatementTranscriptPayload,
///     EncodeStatementTranscriptReturn, EncodeUnsignedIntentTranscriptParams,
///     EncodeUnsignedIntentTranscriptPayload, EncodeUnsignedIntentTranscriptReturn,
///     ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
///     ExtractSignedIntentTranscriptReturn, IChainFormsPort,
/// };
/// use chain_port::call::{
///     ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
///     ChainEndpointOrdinalConstructorParams, ChainRegisteredEndpoint,
///     ChainRegisteredEndpointConstructorParams, PRIMARY_CHAIN_ENDPOINT_INDEX,
/// };
/// use chain_port::ledger_views::ChainIdentifier;
/// use chain_port::port_substitute::{
///     ChainPortSubstituteOverrides, ChainSubstituteInitialStateOverrides,
///     build_chain_port_substitute, build_chain_substitute_initial_state,
/// };
/// use concrete_chain_forms_evm::concrete::{
///     EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
/// };
/// use concrete_chain_forms_evm::settings::{
///     EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::concrete::{
///     CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::declaration::{
///     CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::settings::{
///     CtMerkleSettings, CtMerkleSettingsConstructorParams,
/// };
/// use concrete_identity_publisher_authority::concrete::{
///     PublisherAuthorityIdentityConcrete, PublisherAuthorityIdentityConcreteParams,
///     PublisherAuthorityIdentityConcretePayload, PublisherAuthorityIdentityDeps,
/// };
/// use concrete_identity_publisher_authority::settings::PublisherAuthorityIdentitySettings;
/// use hashing_port::call::{HashingCallDeps, HashingCallMember};
/// use hashing_port::declaration::HashingIdentifier;
/// use identity_port::declaration::IdentityIdentifier;
/// use identity_port::error::{IdentityDisposition, IdentityRecoveryAction};
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use signature_port::call::SignatureCallDeps;
/// use signature_port::declaration::SignatureIdentifier;
/// use signature_port::port::{
///     ISignaturePort, SignatureSignFuture, SignatureSignParams, SignatureSignPayload,
///     SignatureVerifyFuture, SignatureVerifyParams, SignatureVerifyPayload,
/// };
///
/// struct StubSigPort;
/// impl ISignaturePort for StubSigPort {
///     fn sign<'a>(&'a self, _p: SignatureSignParams, _pl: SignatureSignPayload) -> SignatureSignFuture<'a> {
///         unreachable!("doctest constructs concrete only")
///     }
///     fn verify<'a>(&'a self, _p: SignatureVerifyParams, _pl: SignatureVerifyPayload) -> SignatureVerifyFuture<'a> {
///         unreachable!("doctest constructs concrete only")
///     }
/// }
///
/// struct StubPqFormsPort;
/// impl IChainFormsPort for StubPqFormsPort {
///     fn derive_principal(&self, _p: DerivePrincipalParams, _pl: DerivePrincipalPayload) -> DerivePrincipalReturn {
///         unreachable!("doctest constructs concrete only")
///     }
///     fn encode_statement_transcript(&self, _p: EncodeStatementTranscriptParams, _pl: EncodeStatementTranscriptPayload) -> EncodeStatementTranscriptReturn {
///         unreachable!("doctest constructs concrete only")
///     }
///     fn encode_unsigned_intent_transcript(&self, _p: EncodeUnsignedIntentTranscriptParams, _pl: EncodeUnsignedIntentTranscriptPayload) -> EncodeUnsignedIntentTranscriptReturn {
///         unreachable!("doctest constructs concrete only")
///     }
///     fn assemble_signed_intent(&self, _p: AssembleSignedIntentParams, _pl: AssembleSignedIntentPayload) -> AssembleSignedIntentReturn {
///         unreachable!("doctest constructs concrete only")
///     }
///     fn extract_signed_intent_transcript(&self, _p: ExtractSignedIntentTranscriptParams, _pl: ExtractSignedIntentTranscriptPayload) -> ExtractSignedIntentTranscriptReturn {
///         unreachable!("doctest constructs concrete only")
///     }
/// }
///
/// // Arrange
/// let settings = PublisherAuthorityIdentitySettings::try_from_json_bytes(b"{}")?;
/// let hash_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
///     raw_settings: serde_json::json!({}),
/// })?;
/// let hash_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
///     member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
///     admitted_settings: Some(hash_settings),
/// })?;
/// let hash_port = Arc::new(CtMerkleHashingConcrete::new(
///     CtMerkleHashingConcreteConstructorParams {
///         settings: hash_settings,
///         declaration: hash_decl.clone(),
///     },
/// ));
/// let hashing_call_deps = HashingCallDeps {
///     members: BTreeMap::from([(
///         HashingIdentifier::CtMerkle,
///         HashingCallMember {
///             declaration: hash_decl.member_declaration().clone(),
///             port: hash_port,
///         },
///     )]),
/// };
/// let signature_call_deps = SignatureCallDeps {
///     members: BTreeMap::from([(SignatureIdentifier::MlDsa87, Arc::new(StubSigPort) as Arc<dyn ISignaturePort>)]),
/// };
/// let evm_forms = Arc::new(EvmChainFormsConcrete::new(EvmChainFormsConcreteConstructorParams {
///     settings: EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {}),
/// }));
/// let chain_forms_call_deps = ChainFormsCallDeps {
///     members: BTreeMap::from([
///         (ChainFormsIdentifier::Evm, evm_forms as Arc<dyn IChainFormsPort>),
///         (ChainFormsIdentifier::Pq, Arc::new(StubPqFormsPort) as Arc<dyn IChainFormsPort>),
///     ]),
/// };
/// let ordinal = ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams {
///     ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX,
/// })?;
/// let base_state = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
///     chain_identifier: Some(ChainIdentifier::Base),
///     ..Default::default()
/// });
/// let base_decl = base_state.member_declaration().clone();
/// let base_sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
///     chain_identifier: Some(ChainIdentifier::Base),
///     initial_state: Some(base_state),
/// });
/// let pq_state = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
///     chain_identifier: Some(ChainIdentifier::ChainPq),
///     ..Default::default()
/// });
/// let pq_decl = pq_state.member_declaration().clone();
/// let pq_sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
///     chain_identifier: Some(ChainIdentifier::ChainPq),
///     initial_state: Some(pq_state),
/// });
/// let chain_call_deps = ChainCallDeps::try_new(ChainCallDepsConstructorParams {
///     endpoints: vec![
///         ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
///             endpoint_ordinal: ordinal,
///             declaration: base_decl,
///             port: Arc::new(base_sub),
///         })?,
///         ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
///             endpoint_ordinal: ordinal,
///             declaration: pq_decl,
///             port: Arc::new(pq_sub),
///         })?,
///     ],
/// })?;
/// let params = PublisherAuthorityIdentityConcreteParams {
///     hashing_identifier: HashingIdentifier::CtMerkle,
///     ml_dsa_87_signature_identifier: SignatureIdentifier::MlDsa87,
///     chain_endpoint_ordinal: ordinal,
///     minimum_chain_settlement_tier: SettlementTierIdentifier::Soft,
/// };
/// let payload = PublisherAuthorityIdentityConcretePayload { settings };
/// let incomplete_deps = PublisherAuthorityIdentityDeps {
///     hashing_call_deps: HashingCallDeps { members: BTreeMap::new() },
///     signature_call_deps: signature_call_deps.clone(),
///     chain_forms_call_deps: chain_forms_call_deps.clone(),
///     chain_call_deps: chain_call_deps.clone(),
/// };
/// let complete_deps = PublisherAuthorityIdentityDeps {
///     hashing_call_deps,
///     signature_call_deps,
///     chain_forms_call_deps,
///     chain_call_deps,
/// };
///
/// // Act
/// let refused = PublisherAuthorityIdentityConcrete::try_new(incomplete_deps, params, payload);
/// let concrete = PublisherAuthorityIdentityConcrete::try_new(complete_deps, params, payload)?;
/// let debug_text = format!("{concrete:?}");
///
/// // Assert
/// let err = refused.expect_err("missing hashing member must be refused");
/// assert_eq!(err.disposition(), IdentityDisposition::PreEffectFailure);
/// assert_eq!(err.recovery_action(), IdentityRecoveryAction::SelectAdmittedIdentityMember);
/// assert_eq!(concrete.declaration().identifier(), IdentityIdentifier::PublisherAuthority);
/// assert_eq!(
///     concrete.declaration().authority_posture(),
///     DeploymentAuthorityPosture::ExplicitPublisher
/// );
/// assert_eq!(concrete.params(), params);
/// assert!(debug_text.contains("PublisherAuthorityIdentityConcrete"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct PublisherAuthorityIdentityConcrete {
    pub(super) declaration: IdentityMemberDeclaration,
    pub(super) deps: PublisherAuthorityIdentityDeps,
    pub(super) params: PublisherAuthorityIdentityConcreteParams,
}
