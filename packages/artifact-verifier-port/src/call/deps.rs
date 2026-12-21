//! Constructors, accessors, secret-free and port-safe `Debug`, `Display`, and `std::error::Error` implementations for [`RegisteredArtifactVerifierMember`], [`ArtifactVerifierCallDeps`], and [`ArtifactVerifierCallDepsError`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter, Write as _};
use std::sync::Arc;

use crate::declaration::{
    ArtifactVerifierDeclaration, ArtifactVerifierIdentifier, ArtifactVerifierOutput,
};
use crate::error::{ArtifactVerifierError, ArtifactVerifierRefusalDetailKind};
use crate::port::IArtifactVerifierPort;

use super::interface::ArtifactVerifierCallPayload;

pub(super) struct CallTelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl CallTelemetryTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(super) fn build_call_span(
    verifier_name: &'static str,
    payload: &ArtifactVerifierCallPayload,
) -> tracing::Span {
    let exec_key = payload.execution_context.execution_idempotency_key();
    let execution_scope = exec_key.execution_scope_kind().name();
    let correlation_id_hex = encode_lower_hex(exec_key.correlation_id());
    let stage_identity_digest_hex = encode_lower_hex(exec_key.stage_identity_digest());
    let issued_at_unix_millis = exec_key.issued_at_unix_millis();
    tracing::info_span!(
        "artifact_verifier_call",
        verifier = verifier_name,
        execution_scope = execution_scope,
        correlation_id = correlation_id_hex.as_str(),
        stage_identity_digest = stage_identity_digest_hex.as_str(),
        issued_at_unix_millis = issued_at_unix_millis,
    )
}

pub(super) fn emit_call_success_event(
    verifier_name: &'static str,
    duration_micros: u64,
    output: &ArtifactVerifierOutput,
) {
    tracing::info!(
        verifier = verifier_name,
        duration_micros = duration_micros,
        attestation_form = output.output_forms().attestation_form.name(),
        single_use_ticket_committed = output.single_use_commit_receipt.is_some(),
        "artifact verifier family call succeeded"
    );
}

pub(super) fn emit_call_error_event(
    verifier_name: &'static str,
    duration_micros: u64,
    error: &ArtifactVerifierError,
) {
    let disposition = error.disposition().name();
    let refusal_detail_kind = error
        .refusal_detail_kind()
        .map(ArtifactVerifierRefusalDetailKind::name);
    let refusal_detail = error.refusal_detail().map(ToString::to_string);
    let recovery_action = error.recovery_action().name();
    let unconsumed_ticket_form = error
        .unconsumed_single_use_ticket_form()
        .map(|form| form.to_string());
    tracing::warn!(
        verifier = verifier_name,
        duration_micros = duration_micros,
        disposition = disposition,
        refusal_detail_kind = refusal_detail_kind,
        refusal_detail = refusal_detail.as_deref(),
        recovery_action = recovery_action,
        unconsumed_ticket_form = unconsumed_ticket_form.as_deref(),
        "artifact verifier family call refused or failed"
    );
}

use super::interface::{
    ArtifactVerifierCallDeps, ArtifactVerifierCallDepsConstructorParams,
    ArtifactVerifierCallDepsError, ArtifactVerifierCallDepsErrorConstructorParams,
    ArtifactVerifierCallDepsReturn, EmptyArtifactVerifierCallDepsParams,
    RegisteredArtifactVerifierMember, RegisteredArtifactVerifierMemberParams,
    SingleArtifactVerifierMemberDepsParams,
};

struct DebugMembersMap<'a>(
    &'a BTreeMap<ArtifactVerifierIdentifier, RegisteredArtifactVerifierMember>,
);

impl Debug for DebugMembersMap<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (key, member) in self.0 {
            map.entry(&key.name(), member);
        }
        map.finish()
    }
}

impl Debug for RegisteredArtifactVerifierMemberParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredArtifactVerifierMemberParams")
            .field("identifier", &self.declaration.identifier().name())
            .field("declaration", &self.declaration)
            .field("port", &"<dyn IArtifactVerifierPort>")
            .finish()
    }
}

impl Debug for RegisteredArtifactVerifierMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredArtifactVerifierMember")
            .field("identifier", &self.declaration.identifier().name())
            .field("declaration", &self.declaration)
            .field("port", &"<dyn IArtifactVerifierPort>")
            .finish()
    }
}

impl Debug for ArtifactVerifierCallDepsConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactVerifierCallDepsConstructorParams")
            .field("members", &DebugMembersMap(&self.members))
            .finish()
    }
}

impl Debug for ArtifactVerifierCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactVerifierCallDeps")
            .field("members", &DebugMembersMap(&self.members))
            .finish()
    }
}

impl RegisteredArtifactVerifierMember {
    /// Infallibly binds a validated [`ArtifactVerifierDeclaration`] beside its dynamically dispatchable [`IArtifactVerifierPort`] handle (`SI-04`, `S30`).
    #[must_use]
    pub fn new(params: RegisteredArtifactVerifierMemberParams) -> Self {
        Self {
            declaration: params.declaration,
            port: params.port,
        }
    }

    /// Returns the closed [`ArtifactVerifierIdentifier`] declared by this registered member.
    #[must_use]
    pub fn identifier(&self) -> ArtifactVerifierIdentifier {
        self.declaration.identifier()
    }

    /// Borrows this member's validated [`ArtifactVerifierDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &ArtifactVerifierDeclaration {
        &self.declaration
    }

    /// Borrows this member's dynamically dispatchable `Arc<dyn IArtifactVerifierPort>` handle.
    #[must_use]
    pub const fn port(&self) -> &Arc<dyn IArtifactVerifierPort> {
        &self.port
    }
}

impl ArtifactVerifierCallDepsError {
    /// Infallibly constructs a composition-root key-mismatch error from its `(map_key, declared_identifier)` pair.
    #[must_use]
    pub const fn new(params: ArtifactVerifierCallDepsErrorConstructorParams) -> Self {
        Self {
            map_key: params.map_key,
            declared_identifier: params.declared_identifier,
        }
    }

    /// Returns the mismatched `BTreeMap` registration key.
    #[must_use]
    pub const fn map_key(self) -> ArtifactVerifierIdentifier {
        self.map_key
    }

    /// Returns the identifier declared inside the registered member's declaration.
    #[must_use]
    pub const fn declared_identifier(self) -> ArtifactVerifierIdentifier {
        self.declared_identifier
    }
}

impl Display for ArtifactVerifierCallDepsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "artifact verifier call deps registration key {} disagrees with declared identifier {}",
            self.map_key.name(),
            self.declared_identifier.name()
        )
    }
}

impl Error for ArtifactVerifierCallDepsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl ArtifactVerifierCallDeps {
    /// Infallibly constructs an empty deterministic verifier registration table from [`EmptyArtifactVerifierCallDepsParams`].
    #[must_use]
    pub const fn empty(params: EmptyArtifactVerifierCallDepsParams) -> Self {
        let EmptyArtifactVerifierCallDepsParams {} = params;
        Self {
            members: BTreeMap::new(),
        }
    }

    /// Infallibly constructs a single-member registration table keyed by `params.member.identifier()`.
    #[must_use]
    pub fn from_single_member(params: SingleArtifactVerifierMemberDepsParams) -> Self {
        let mut members = BTreeMap::new();
        members.insert(params.member.identifier(), params.member);
        Self { members }
    }

    /// Validates once at composition-root wiring time that every `(map_key, member)` entry satisfies `map_key == member.identifier()` (`SI-04`, `S30`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-04, S30, BRANCH-CALL-DEPS-TRY-NEW-KEY-MISMATCH-REFUSED, BRANCH-CALL-DEPS-TRY-NEW-COHERENT-ADMITTED
    /// // Contract: ArtifactVerifierCallDeps::try_new admits coherent BTreeMap registrations and refuses key-to-declaration mismatches ahead of any runtime family call.
    /// // Arrange: a minimal dyn IArtifactVerifierPort paired with a Sigstore declaration inserted under both Sigstore (coherent) and Authenticode (mismatched).
    /// // Act: construct ArtifactVerifierCallDeps via try_new for the coherent map and for the mismatched map.
    /// // Assert: the coherent map succeeds with len() == 1, !is_empty(), and get(Sigstore).is_some(), while the mismatched map returns Err equal to ArtifactVerifierCallDepsError(Authenticode, Sigstore).
    /// use std::collections::BTreeMap;
    /// use std::sync::Arc;
    /// use artifact_verifier_port::call::{
    ///     ArtifactVerifierCallDeps, ArtifactVerifierCallDepsConstructorParams,
    ///     ArtifactVerifierCallDepsError, ArtifactVerifierCallDepsErrorConstructorParams,
    ///     RegisteredArtifactVerifierMember, RegisteredArtifactVerifierMemberParams,
    /// };
    /// use artifact_verifier_port::declaration::{
    ///     ArtifactVerifierDeclaration, ArtifactVerifierIdentifier, CanonicalMemberDeclarationParams,
    /// };
    /// use artifact_verifier_port::error::{
    ///     ArtifactVerifierError, PreEffectArtifactVerifierDisposition,
    ///     PreEffectRefusalDetailErrorParams, RecoverableArtifactVerifierRefusalDetail,
    ///     ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
    /// };
    /// use artifact_verifier_port::port::{
    ///     ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
    ///     IArtifactVerifierPort,
    /// };
    ///
    /// struct MinimalPort;
    /// impl IArtifactVerifierPort for MinimalPort {
    ///     fn verify_artifact<'a>(
    ///         &'a self,
    ///         _params: ArtifactVerifierPortParams,
    ///         payload: ArtifactVerifierPortPayload,
    ///     ) -> ArtifactVerifierCallFuture<'a> {
    ///         Box::pin(async move {
    ///             Err(ArtifactVerifierError::from_validated(
    ///                 ValidatedArtifactVerifierErrorParams {
    ///                     spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
    ///                         PreEffectRefusalDetailErrorParams {
    ///                             disposition: PreEffectArtifactVerifierDisposition::PreEffectFailure,
    ///                             detail: RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier {
    ///                                 identifier: ArtifactVerifierIdentifier::Sigstore,
    ///                             },
    ///                             unconsumed_single_use_ticket: payload.input.single_use_ticket,
    ///                         },
    ///                     ),
    ///                 },
    ///             ))
    ///         })
    ///     }
    /// }
    ///
    /// // Arrange
    /// let member = RegisteredArtifactVerifierMember::new(RegisteredArtifactVerifierMemberParams {
    ///     declaration: ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams {
    ///         identifier: ArtifactVerifierIdentifier::Sigstore,
    ///     }),
    ///     port: Arc::new(MinimalPort),
    /// });
    ///
    /// // Act
    /// let coherent = ArtifactVerifierCallDeps::try_new(ArtifactVerifierCallDepsConstructorParams {
    ///     members: BTreeMap::from([(ArtifactVerifierIdentifier::Sigstore, member.clone())]),
    /// })?;
    /// let mismatched =
    ///     ArtifactVerifierCallDeps::try_new(ArtifactVerifierCallDepsConstructorParams {
    ///         members: BTreeMap::from([(ArtifactVerifierIdentifier::Authenticode, member)]),
    ///     });
    ///
    /// // Assert
    /// assert_eq!(coherent.len(), 1);
    /// assert!(!coherent.is_empty());
    /// assert!(coherent.get(ArtifactVerifierIdentifier::Sigstore).is_some());
    /// assert_eq!(
    ///     mismatched.expect_err("key mismatch must be refused"),
    ///     ArtifactVerifierCallDepsError::new(ArtifactVerifierCallDepsErrorConstructorParams {
    ///         map_key: ArtifactVerifierIdentifier::Authenticode,
    ///         declared_identifier: ArtifactVerifierIdentifier::Sigstore,
    ///     })
    /// );
    /// # Ok::<(), ArtifactVerifierCallDepsError>(())
    /// ```
    pub fn try_new(
        params: ArtifactVerifierCallDepsConstructorParams,
    ) -> ArtifactVerifierCallDepsReturn {
        for (&map_key, member) in &params.members {
            let declared_identifier = member.identifier();
            if map_key != declared_identifier {
                return Err(ArtifactVerifierCallDepsError::new(
                    ArtifactVerifierCallDepsErrorConstructorParams {
                        map_key,
                        declared_identifier,
                    },
                ));
            }
        }
        Ok(Self {
            members: params.members,
        })
    }

    /// Borrows the deterministic `BTreeMap` of registered verifier members.
    #[must_use]
    pub const fn members(
        &self,
    ) -> &BTreeMap<ArtifactVerifierIdentifier, RegisteredArtifactVerifierMember> {
        &self.members
    }

    /// Looks up a registered verifier member by closed [`ArtifactVerifierIdentifier`].
    #[must_use]
    pub fn get(
        &self,
        identifier: ArtifactVerifierIdentifier,
    ) -> Option<&RegisteredArtifactVerifierMember> {
        self.members.get(&identifier)
    }

    /// Returns the number of registered verifier members.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Returns `true` when zero verifier members are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}
