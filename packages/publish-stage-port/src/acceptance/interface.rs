//! Public direct acceptance signature aliases and uniquely owned secret-free [`PublishStageCompositionRefusal`] error surface for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};
use protocol_products::swarm_locators::SwarmLocatorForm;

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PublishStageDeclarationError,
    PublishStageFinalityMode, PublishStageInnerFamilyKind, PublishStageInputForms,
    PublishStageInputSlotRole, PublishStageMemberDeclaration, PublishStageOperationKind,
    PublishStageOutputForms, PublishStageOutputSlotRole, PublishStagePlanParams,
};

/// Direct two-arm acceptance return alias emitting [`PublishStageOutputForms`] or [`PublishStageCompositionRefusal`] with zero per-function return wrapper (`IC-05`).
pub type PublishStageAcceptanceReturn =
    Result<PublishStageOutputForms, PublishStageCompositionRefusal>;

/// Function pointer type matching [`super::admit_publish_stage_composition`] (`IC-05`).
pub type AdmitPublishStageCompositionFn = fn(
    &PublishStageMemberDeclaration,
    &PublishStagePlanParams,
    &PublishStageInputForms,
) -> PublishStageAcceptanceReturn;

/// Uniquely owned, secret-free, thread-safe pre-run composition refusal (`Send + Sync + 'static`, zero `Arc` or `Rc`, distinct from runtime `PublishStageError` and runtime value refusals; `IC-05`, `PC-01` to `PC-03`, `LC-03`, `LI-01`, `FF-09`, `R10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStageCompositionRefusal {
    /// Planned operation is absent from the member declaration's `supported_operations` (`IC-05`).
    OperationNotAccepted {
        /// Planned publish-stage operation kind.
        operation: PublishStageOperationKind,
    },
    /// Planned `CAIP-2` chain namespace is absent from the member declaration's `accepted_chain_namespaces` (`IC-05`, `LC-03`).
    ChainNamespaceNotAccepted {
        /// Planned `CAIP-2` chain namespace.
        chain_namespace: Caip2ChainNamespace,
    },
    /// Planned catalog pricing tier is absent from the member declaration's `accepted_pricing_tiers` (`IC-05`, `LC-03`, `R10`).
    PricingTierNotAccepted {
        /// Planned catalog pricing tier.
        pricing_tier: CatalogPricingTier,
    },
    /// Planned key-derivation lineage is absent from the member declaration's `accepted_key_lineages` (`IC-05`, `PC-01`, `PC-02`).
    KeyLineageNotAccepted {
        /// Planned key-derivation lineage.
        lineage: KeyDerivationLineage,
    },
    /// Planned derivation KDF suite is absent from the member declaration's `accepted_kdf_suites` (`IC-05`, `PC-01`).
    KdfSuiteNotAccepted {
        /// Planned derivation KDF suite.
        kdf_suite: SuiteKdfIdentifier,
    },
    /// Planned `LI-01` content-terms form is absent from the member declaration's `accepted_content_terms_forms` (`IC-05`, `LI-01`, `LC-03`).
    ContentTermsFormNotAccepted {
        /// Planned content-terms form descriptor.
        content_terms_form: ContentTermsFormDescriptor,
    },
    /// Planned Option C1 plaintext-root disclosure mode is absent from the member declaration's `accepted_disclosure_modes` (`IC-05`, `LC-03`).
    DisclosureModeNotAccepted {
        /// Planned plaintext-root disclosure mode.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// Planned compatibility-statement form is absent from the member declaration's `accepted_statement_forms` (`IC-05`, `LC-03`).
    StatementFormNotAccepted {
        /// Planned compatibility-statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Planned credential-KEM form is absent from the member declaration's `accepted_credential_forms` (`IC-05`, `PC-01`, `PC-02`, `R10`).
    CredentialFormNotAccepted {
        /// Planned credential-KEM form descriptor.
        credential_form: CredentialForm,
    },
    /// Planned `FF-09` dependency-closure mode is absent from the member declaration's `accepted_closure_modes` (`IC-05`, `FF-09`).
    ClosureModeNotAccepted {
        /// Planned dependency-closure mode.
        closure_mode: DependencyClosureMode,
    },
    /// Planned `FF-09` transitive dependency-closure count exceeds the member declaration's `max_closure_dependencies` ceiling (`IC-05`, `FF-09`).
    ClosureDependencyCountExceedsDeclarationCapacity {
        /// Caller-planned transitive dependency count.
        declared_count: u16,
        /// Member declaration's inclusive dependency-closure capacity ceiling.
        declaration_max_count: u16,
    },
    /// Planned static saga finality mode has no entry in the member declaration's `finality_declarations` (`IC-05`).
    FinalityModeNotDeclared {
        /// Planned static finality mode.
        finality_mode: PublishStageFinalityMode,
    },
    /// Crash-repeatable finality declaration lacked explicit plan-parameter crash-repetition admission (`IC-05`).
    CrashRepetitionNotAdmitted {
        /// Planned publish-stage operation kind.
        operation: PublishStageOperationKind,
        /// Planned static finality mode.
        finality_mode: PublishStageFinalityMode,
    },
    /// Forward stage admission encountered a `SagaCompensation` or `SagaFinalizer` execution scope (`IC-05`).
    InvalidForwardExecutionScope {
        /// Planned static finality mode.
        finality_mode: PublishStageFinalityMode,
        /// Disallowed non-forward execution idempotency scope kind.
        actual_scope: ExecutionIdempotencyScopeKind,
    },
    /// Member declaration's `fixed_inner_families` omitted a required inner collaborator family for `(operation, dependency_closure_mode)` (`IC-05`, `PC-01`, `PC-02`, `FF-09`, `R10`).
    RequiredInnerFamilyMissing {
        /// Planned publish-stage operation kind.
        operation: PublishStageOperationKind,
        /// Earliest missing required inner family in canonical ascending `Ord` order.
        inner_family: PublishStageInnerFamilyKind,
    },
    /// Input compatibility-statement form disagreed with the planned `CompatibilityStatementFormDescriptor` (`IC-05`, `LC-03`).
    CompatibilityStatementFormMismatch {
        /// Compatibility-statement form required by `plan_params`.
        expected_form: CompatibilityStatementFormDescriptor,
        /// Conflicting compatibility-statement form received in `input_forms`.
        actual_form: CompatibilityStatementFormDescriptor,
    },
    /// Input release compatibility-set form disallows the planned compatibility-statement form (`IC-05`, `LC-03`).
    ReleaseSetDisallowsStatementForm {
        /// Received release compatibility-set form descriptor.
        release_set_form: ReleaseCompatibilitySetFormDescriptor,
        /// Planned compatibility-statement form refused by `release_set_form`.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Input piece-geometry `AES-256-CTR` counter layout disagreed with the planned key hierarchy (`IC-05`, `PC-01`, `PC-02`).
    CounterLayoutMismatch {
        /// Counter layout required by `plan_params.key_hierarchy_form()`.
        expected_layout: CounterLayout,
        /// Conflicting counter layout received in `input_forms`.
        actual_layout: CounterLayout,
    },
    /// Input group-index wire form disagreed with the planned key hierarchy (`IC-05`, `PC-01`).
    GroupIndexFormMismatch {
        /// Group-index wire form required by `plan_params.key_hierarchy_form()`.
        expected_form: GroupIndexForm,
        /// Conflicting group-index wire form received in `input_forms`.
        actual_form: GroupIndexForm,
    },
    /// Input plaintext Merkle root disclosure mode disagreed with the planned Option C1 disclosure mode (`IC-05`, `LC-03`, `PC-01`, `PC-02`).
    PlaintextDisclosureModeMismatch {
        /// Disclosure mode required by `plan_params`.
        expected_mode: PlaintextRootDisclosureMode,
        /// Conflicting disclosure mode received in `input_forms.plaintext_root_form()`.
        actual_mode: PlaintextRootDisclosureMode,
    },
    /// Lattice-bearing algebraic capability choice paired with a non-`CtMerkle512_4kV1` deployment commitment scheme (`IC-05`, `LC-03`, `PC-01`).
    DisallowedCommitmentSchemeForCapability {
        /// Lattice-bearing algebraic capability choice from `plan_params.credential_form()`.
        capability_choice: AlgebraicCapabilityChoice,
        /// Disallowed commitment scheme received in `input_forms.ciphertext_root_form()`.
        actual_scheme: CommitmentSchemeId,
    },
    /// Sidecar root, keyed plaintext root, or swarm-locator commitment scheme disagreed with the ciphertext root's `CommitmentSchemeId` (`IC-05`, `PC-01`, `PC-02`, `FF-09`).
    CommitmentSchemeSlotMismatch {
        /// Input slot holding the conflicting commitment scheme.
        slot: PublishStageInputSlotRole,
        /// Deployment commitment scheme established by `input_forms.ciphertext_root_form()`.
        expected_scheme: CommitmentSchemeId,
        /// Conflicting commitment scheme observed in `slot`.
        actual_scheme: CommitmentSchemeId,
    },
    /// Input `LI-01` content-terms form disagreed with the planned `ContentTermsFormDescriptor` (`IC-05`, `LI-01`, `LC-03`).
    ContentTermsFormMismatch {
        /// Content-terms form required by `plan_params`.
        expected_form: ContentTermsFormDescriptor,
        /// Conflicting content-terms form received in `input_forms`.
        actual_form: ContentTermsFormDescriptor,
    },
    /// Input swarm-locator form is absent from the member declaration's `accepted_swarm_locator_forms` (`IC-05`, `PC-01`, `FF-09`).
    SwarmLocatorFormNotAccepted {
        /// Input slot carrying the unaccepted swarm-locator form.
        slot: PublishStageInputSlotRole,
        /// Unaccepted input swarm-locator form descriptor.
        form: SwarmLocatorForm,
    },
    /// Projected emitted ciphertext or sidecar swarm-locator form is absent from the member declaration's `accepted_swarm_locator_forms` (`IC-05`, `PC-01`, `FF-09`).
    EmittedSwarmLocatorFormNotAccepted {
        /// Emitted output slot whose projected locator form is unaccepted.
        slot: PublishStageOutputSlotRole,
        /// Projected emitted swarm-locator form descriptor.
        form: SwarmLocatorForm,
    },
    /// Zero-price catalog tier unexpectedly received a payment-asset slot (`LC-03`, `PC-02`).
    UnexpectedPaymentAssetForZeroPriceTier {
        /// Zero-price catalog tier from `plan_params`.
        pricing_tier: CatalogPricingTier,
        /// Unexpected payment-asset form received in `input_forms`.
        actual_form: PaymentAssetIdFormDescriptor,
    },
    /// Priced catalog tier omitted its required payment-asset slot (`LC-03`, `R10`).
    MissingPaymentAssetForPricedTier {
        /// Priced catalog tier from `plan_params`.
        pricing_tier: CatalogPricingTier,
    },
    /// Priced catalog tier received a digest-only payment-asset form instead of a `CAIP-19` native or contract asset (`IC-05`, `LC-03`, `R10`).
    NonCaip19PaymentAssetRefused {
        /// Priced catalog tier from `plan_params`.
        pricing_tier: CatalogPricingTier,
        /// Refused non-`CAIP-19` payment-asset form descriptor.
        actual_form: PaymentAssetIdFormDescriptor,
    },
    /// Input publisher derivation-seed presence or byte length disagreed with the planned key hierarchy (`IC-05`, `PC-01`, `PC-02`).
    PublisherSeedFormMismatch {
        /// Publisher derivation-seed form required by `plan_params.key_hierarchy_form()`.
        expected_form: Option<SecretFormDescriptor>,
        /// Conflicting publisher derivation-seed form received in `input_forms`.
        actual_form: Option<SecretFormDescriptor>,
    },
    /// Input cryptographic suite `CredentialForm` disagreed with the planned `CredentialForm` (`IC-05`, `PC-01`, `PC-02`, `R10`).
    CredentialFormMismatch {
        /// Credential form required by `plan_params`.
        expected_form: CredentialForm,
        /// Conflicting credential form received in `input_forms`.
        actual_form: CredentialForm,
    },
    /// Input header-sidecar wrapping suite disagreed with the planned key hierarchy (`IC-05`, `PC-01`, `R10`).
    SidecarWrapSuiteMismatch {
        /// Wrapping suite required by `plan_params.key_hierarchy_form()`.
        expected_suite: SidecarWrapSuiteIdentifier,
        /// Conflicting wrapping suite received in `input_forms`.
        actual_suite: SidecarWrapSuiteIdentifier,
    },
    /// Input delivery-statement form disallows `DeliveryPurpose::Mint` issuance (`IC-05`, `PC-01`, `PC-02`, `R10`).
    DeliveryStatementDisallowsMintIssuance {
        /// Transfer-only delivery-statement form descriptor received in `input_forms`.
        delivery_statement_form: DeliveryStatementFormDescriptor,
    },
    /// Input signed-intent form disagreed with the `CAIP-2` chain namespace's `expected_signed_intent_form()` (`IC-05`, `LC-03`, `PC-01`, `PC-02`).
    SignedIntentFormMismatch {
        /// Signed-intent form required by `plan_params.expected_signed_intent_form()`.
        expected_form: SignedIntentFormDescriptor,
        /// Conflicting signed-intent form received in `input_forms`.
        actual_form: SignedIntentFormDescriptor,
    },
    /// Input signed-intent form is absent from the member declaration's `accepted_signed_intent_forms` (`IC-05`, `PC-01`, `PC-02`).
    SignedIntentFormNotAccepted {
        /// Unaccepted signed-intent form descriptor.
        form: SignedIntentFormDescriptor,
    },
    /// Explicit-publisher operation omitted its required publisher authority proof class (`PC-01`, `PC-03`).
    MissingPublisherAuthorityProofClass {
        /// Explicit-publisher operation requiring an authority proof class.
        operation: PublishStageOperationKind,
    },
    /// Publisher authority proof class is absent from the member declaration's `accepted_proof_classes` (`IC-05`, `PC-01`, `PC-03`).
    AuthorityProofClassNotAccepted {
        /// Unaccepted claim-proof class identifier.
        proof_class: ClaimProofClassIdentifier,
    },
    /// First Finder escrow dependency-closure bootstrap unexpectedly carried a publisher authority proof (`PC-02`, `FF-09`).
    UnexpectedPublisherAuthorityProofForEscrow {
        /// First Finder escrow operation (`BootstrapDependencyClosure`).
        operation: PublishStageOperationKind,
        /// Unexpected publisher authority proof class supplied on escrow.
        proof_class: ClaimProofClassIdentifier,
    },
    /// First Finder escrow dependency-closure bootstrap unexpectedly carried a `CT-CLAIM-VOUCHER-V1` claim voucher (`PC-02`, `PC-03`, `FF-09`).
    UnexpectedClaimVoucherForEscrow {
        /// First Finder escrow operation (`BootstrapDependencyClosure`).
        operation: PublishStageOperationKind,
        /// Unexpected claim-voucher form descriptor supplied on escrow.
        voucher_form: ClaimVoucherFormDescriptor,
    },
    /// Optional explicit-publisher claim-voucher form disagreed with `plan_params.expected_claim_voucher_form()` (`IC-05`, `PC-03`, `LC-03`).
    ClaimVoucherFormMismatch {
        /// Claim-voucher form required by `plan_params.expected_claim_voucher_form()`.
        expected_form: ClaimVoucherFormDescriptor,
        /// Conflicting claim-voucher form received in `input_forms`.
        actual_form: ClaimVoucherFormDescriptor,
    },
    /// Optional explicit-publisher claim-voucher form is absent from the member declaration's `accepted_claim_voucher_forms` (`IC-05`, `PC-03`).
    ClaimVoucherFormNotAccepted {
        /// Unaccepted claim-voucher form descriptor.
        form: ClaimVoucherFormDescriptor,
    },
    /// Input post-quantum key-commitment slot was not `InitialMlDsa87Anchor` (`IC-05`, `PC-01`).
    NonInitialPqKeyCommitmentForm {
        /// Non-initial post-quantum key-commitment form descriptor received in `input_forms`.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// Input handshake key-commitment form is disallowed on the planned `CAIP-2` chain namespace (`IC-05`, `LC-03`, `PC-01`).
    HandshakeKeyCommitmentDisallowedForChain {
        /// Planned `CAIP-2` chain namespace.
        chain_namespace: Caip2ChainNamespace,
        /// Disallowed handshake key-commitment form descriptor received in `input_forms`.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Upstream `PublishStageDeclarationError` surfaced intact via `std::error::Error::source` (`IC-05`).
    Declaration(PublishStageDeclarationError),
}
