//! Six-root discovery bundle validation/accessors/digests and discovery input, invocation envelope, and port payload operations for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, ExecutionIdempotencyScopeKind, InputFingerprint,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, ProductKeyedDigestParams,
};

use crate::declaration::{
    PlatformPathsInputForms, PlatformPathsMemberDeclaration, PlatformPathsOutputForms,
    StoreRootKind, StoreRootSlotSpec,
};

use super::interface_port::{
    PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputDecodeReceiptReturn,
    PlatformPathsDiscoveryInputReceiptParams, PlatformPathsDiscoveryInputView,
    PlatformPathsExecutionScopeCheckReturn, PlatformPathsInputFingerprintParams,
    PlatformPathsInputFingerprintReturn, PlatformPathsInvocationEnvelope, PlatformPathsPortPayload,
    PlatformPathsPortProductError,
};
use super::interface_products::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams,
    DiscoveredPlatformPathsDecodeReceiptReturn, DiscoveredPlatformPathsReceiptParams,
    DiscoveredPlatformPathsTryNewReturn, DiscoveredPlatformPathsView,
    DiscoveredPlatformPathsViewConstructorParams, HostTargetReceiptParams,
    MAX_PORT_DIGEST_CONTEXT_BYTES, PLATFORM_PATHS_INPUT_FINGERPRINT_CUSTOMIZATION,
    PlatformPathsKeyedDigestParams, PlatformPathsKeyedDigestReturn, StoreRootDirectoryProduct,
    StoreRootDirectoryView, StoreRootReceiptParams,
};
use super::path_validation::{store_roots_coincide, validate_store_root_path};
use super::products::{PRODUCT_TAG_DISCOVERED_PLATFORM_PATHS, compute_framed_port_keyed_digest};

const INPUT_FINGERPRINT_DESCRIPTOR_HEADER_BYTES: usize = 4;

impl DiscoveredPlatformPathsView {
    /// Validates all six `ST-02` [`StoreRootDirectoryView`] slots against `params.output_forms` and pairwise non-coincidence.
    pub fn try_new(
        params: DiscoveredPlatformPathsViewConstructorParams,
    ) -> DiscoveredPlatformPathsDecodeReceiptReturn {
        let expected_principal = params.output_forms.holder_principal();
        for kind in StoreRootKind::ALL {
            let Some(view) = params.store_roots.get(&kind) else {
                return Err(PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
                    missing_root: kind,
                });
            };
            let expected_form = params.output_forms.store_root(kind);
            let actual_form = view.form_descriptor();
            if actual_form != expected_form {
                return Err(PlatformPathsPortProductError::StoreRootFormMismatch {
                    expected_form,
                    actual_form,
                });
            }
            if view.holder_principal_form != expected_principal {
                return Err(
                    PlatformPathsPortProductError::EncodedStoreRootPrincipalFormMismatch {
                        store_root_kind: kind,
                        expected_principal_form: expected_principal,
                        decoded_principal_form: view.holder_principal_form,
                    },
                );
            }
            validate_store_root_path(
                view.store_root_kind,
                view.path_syntax,
                view.path_byte_limit,
                &view.directory_path,
            )?;
        }

        let path_syntax = params.output_forms.slot_spec().path_syntax();
        for left_root in StoreRootKind::ALL {
            let Some(left_view) = params.store_roots.get(&left_root) else {
                return Err(PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
                    missing_root: left_root,
                });
            };
            for right_root in StoreRootKind::ALL {
                if left_root < right_root {
                    let Some(right_view) = params.store_roots.get(&right_root) else {
                        return Err(PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
                            missing_root: right_root,
                        });
                    };
                    if store_roots_coincide(
                        path_syntax,
                        &left_view.directory_path,
                        &right_view.directory_path,
                    ) {
                        return Err(
                            PlatformPathsPortProductError::CoincidingStoreRootDirectories {
                                left_root,
                                right_root,
                            },
                        );
                    }
                }
            }
        }

        let take =
            |kind: StoreRootKind| -> Result<StoreRootDirectoryView, PlatformPathsPortProductError> {
                params.store_roots.get(&kind).cloned().ok_or(
                    PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
                        missing_root: kind,
                    },
                )
            };
        let config = take(StoreRootKind::Config)?;
        let plaintext_cas = take(StoreRootKind::PlaintextCas)?;
        let ciphertext_store = take(StoreRootKind::CiphertextStore)?;
        let job_store = take(StoreRootKind::JobStore)?;
        let logs_and_metrics = take(StoreRootKind::LogsAndMetrics)?;
        let temporary = take(StoreRootKind::Temporary)?;
        Ok(Self {
            output_forms: params.output_forms,
            config,
            plaintext_cas,
            ciphertext_store,
            job_store,
            logs_and_metrics,
            temporary,
            store_roots: params.store_roots,
        })
    }

    /// Borrows the validated six-root [`PlatformPathsOutputForms`].
    #[must_use]
    pub const fn output_forms(&self) -> &PlatformPathsOutputForms {
        &self.output_forms
    }

    /// Returns the inherited holder [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn holder_principal_form(&self) -> PrincipalIdFormDescriptor {
        self.output_forms.holder_principal()
    }

    /// Returns the uniform [`StoreRootSlotSpec`] shared across all six `ST-02` store roots.
    #[must_use]
    pub const fn slot_spec(&self) -> StoreRootSlotSpec {
        self.output_forms.slot_spec()
    }

    /// Borrows the ordered six-entry [`BTreeMap`] of decoded store-root views.
    #[must_use]
    pub const fn store_roots(&self) -> &BTreeMap<StoreRootKind, StoreRootDirectoryView> {
        &self.store_roots
    }

    /// Total infallible lookup returning the decoded [`StoreRootDirectoryView`] for `kind`.
    #[must_use]
    pub const fn store_root(&self, kind: StoreRootKind) -> &StoreRootDirectoryView {
        match kind {
            StoreRootKind::Config => &self.config,
            StoreRootKind::PlaintextCas => &self.plaintext_cas,
            StoreRootKind::CiphertextStore => &self.ciphertext_store,
            StoreRootKind::JobStore => &self.job_store,
            StoreRootKind::LogsAndMetrics => &self.logs_and_metrics,
            StoreRootKind::Temporary => &self.temporary,
        }
    }
}

impl DiscoveredPlatformPaths {
    /// Receipt-decodes every `ST-02` [`StoreRootDirectoryProduct`] against `params.output_forms` and verifies six-root non-coincidence.
    pub fn try_new(
        params: DiscoveredPlatformPathsConstructorParams,
    ) -> DiscoveredPlatformPathsTryNewReturn {
        let mut decoded_views = BTreeMap::new();
        for kind in StoreRootKind::ALL {
            let Some(product) = params.store_roots.get(&kind) else {
                return Err(PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
                    missing_root: kind,
                });
            };
            let view = product.decode_receipt(StoreRootReceiptParams {
                accepted_form: params.output_forms.store_root(kind),
                expected_holder_principal_form: params.output_forms.holder_principal(),
            })?;
            decoded_views.insert(kind, view);
        }
        let _validated_view =
            DiscoveredPlatformPathsView::try_new(DiscoveredPlatformPathsViewConstructorParams {
                output_forms: params.output_forms.clone(),
                store_roots: decoded_views,
            })?;
        let take = |kind: StoreRootKind| -> Result<StoreRootDirectoryProduct, PlatformPathsPortProductError> {
            params
                .store_roots
                .get(&kind)
                .cloned()
                .ok_or(PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
                    missing_root: kind,
                })
        };
        let config = take(StoreRootKind::Config)?;
        let plaintext_cas = take(StoreRootKind::PlaintextCas)?;
        let ciphertext_store = take(StoreRootKind::CiphertextStore)?;
        let job_store = take(StoreRootKind::JobStore)?;
        let logs_and_metrics = take(StoreRootKind::LogsAndMetrics)?;
        let temporary = take(StoreRootKind::Temporary)?;
        Ok(Self {
            output_forms: params.output_forms,
            config,
            plaintext_cas,
            ciphertext_store,
            job_store,
            logs_and_metrics,
            temporary,
            store_roots: params.store_roots,
        })
    }

    /// Borrows the validated six-root [`PlatformPathsOutputForms`].
    #[must_use]
    pub const fn output_forms(&self) -> &PlatformPathsOutputForms {
        &self.output_forms
    }

    /// Borrows the ordered six-entry [`BTreeMap`] of encoded [`StoreRootDirectoryProduct`] entries.
    #[must_use]
    pub const fn store_roots(&self) -> &BTreeMap<StoreRootKind, StoreRootDirectoryProduct> {
        &self.store_roots
    }

    /// Total infallible lookup returning the [`StoreRootDirectoryProduct`] for `kind`.
    #[must_use]
    pub const fn store_root(&self, kind: StoreRootKind) -> &StoreRootDirectoryProduct {
        match kind {
            StoreRootKind::Config => &self.config,
            StoreRootKind::PlaintextCas => &self.plaintext_cas,
            StoreRootKind::CiphertextStore => &self.ciphertext_store,
            StoreRootKind::JobStore => &self.job_store,
            StoreRootKind::LogsAndMetrics => &self.logs_and_metrics,
            StoreRootKind::Temporary => &self.temporary,
        }
    }

    /// Performs receipt-decoder conformance validation over all six store roots and pairwise non-coincidence against `params.expected_output_forms`.
    pub fn decode_receipt(
        &self,
        params: DiscoveredPlatformPathsReceiptParams,
    ) -> DiscoveredPlatformPathsDecodeReceiptReturn {
        if self.output_forms != params.expected_output_forms {
            return Err(PlatformPathsPortProductError::DiscoveredOutputFormsMismatch);
        }
        let mut decoded_views = BTreeMap::new();
        for kind in StoreRootKind::ALL {
            let view = self
                .store_root(kind)
                .decode_receipt(StoreRootReceiptParams {
                    accepted_form: params.expected_output_forms.store_root(kind),
                    expected_holder_principal_form: params.expected_output_forms.holder_principal(),
                })?;
            decoded_views.insert(kind, view);
        }
        DiscoveredPlatformPathsView::try_new(DiscoveredPlatformPathsViewConstructorParams {
            output_forms: params.expected_output_forms,
            store_roots: decoded_views,
        })
    }

    /// Computes the domain-separated `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] across all six store-root encodings in `StoreRootKind::ALL` order (product tag `3_u8`).
    pub fn keyed_digest(
        &self,
        params: PlatformPathsKeyedDigestParams<'_>,
    ) -> PlatformPathsKeyedDigestReturn {
        let slices = [
            self.config.encoding_slice(),
            self.plaintext_cas.encoding_slice(),
            self.ciphertext_store.encoding_slice(),
            self.job_store.encoding_slice(),
            self.logs_and_metrics.encoding_slice(),
            self.temporary.encoding_slice(),
        ];
        compute_framed_port_keyed_digest(
            PRODUCT_TAG_DISCOVERED_PLATFORM_PATHS,
            self.output_forms.holder_principal().wire_code(),
            &slices,
            params,
        )
    }
}

impl PlatformPathsDiscoveryInput {
    /// Projects [`PlatformPathsInputForms`] from the outer form descriptors of `holder_principal` and `host_target`.
    #[must_use]
    pub fn input_forms(&self) -> PlatformPathsInputForms {
        PlatformPathsInputForms {
            holder_principal: self.holder_principal.form_descriptor(),
            host_target: self.host_target.form_descriptor(),
        }
    }

    /// Returns an empty slice because read-only platform-paths discovery inputs carry zero move-only single-use custody.
    #[must_use]
    pub const fn single_use_forms(&self) -> &'static [SingleUseFormDescriptor] {
        &[]
    }

    /// Returns an empty recovery vector for pre-effect family-error construction on this multi-use read-only family.
    #[must_use]
    pub fn empty_single_use_recovery() -> Vec<SingleUseWrapper> {
        Vec::new()
    }

    /// Checks both outer input-slot descriptors ahead of byte decoding and decodes both boundary products into [`PlatformPathsDiscoveryInputView`].
    pub fn decode_receipt(
        &self,
        params: PlatformPathsDiscoveryInputReceiptParams,
    ) -> PlatformPathsDiscoveryInputDecodeReceiptReturn {
        let actual_principal_form = self.holder_principal.form_descriptor();
        if actual_principal_form != params.accepted_forms.holder_principal {
            return Err(
                PlatformPathsPortProductError::HolderPrincipalSlotFormMismatch {
                    expected_form: params.accepted_forms.holder_principal,
                    actual_form: actual_principal_form,
                },
            );
        }
        let actual_host_form = self.host_target.form_descriptor();
        if actual_host_form != params.accepted_forms.host_target {
            return Err(PlatformPathsPortProductError::HostTargetFormMismatch {
                expected_form: params.accepted_forms.host_target,
                actual_form: actual_host_form,
            });
        }
        let holder_principal = self
            .holder_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: params.accepted_forms.holder_principal,
            })
            .map_err(PlatformPathsPortProductError::DeploymentIdentity)?;
        let host_target = self.host_target.decode_receipt(HostTargetReceiptParams {
            accepted_form: params.accepted_forms.host_target,
        })?;
        Ok(PlatformPathsDiscoveryInputView {
            holder_principal,
            host_target,
        })
    }

    /// Computes a deterministic composite [`InputFingerprint`] over `holder_principal`, `host_target`, descriptor wire codes, and `params.context`.
    pub fn compute_input_fingerprint(
        &self,
        params: PlatformPathsInputFingerprintParams<'_>,
    ) -> PlatformPathsInputFingerprintReturn {
        if params.context.len() > MAX_PORT_DIGEST_CONTEXT_BYTES {
            return Err(PlatformPathsPortProductError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_PORT_DIGEST_CONTEXT_BYTES,
            });
        }
        let principal_digest = self
            .holder_principal
            .keyed_digest(ProductKeyedDigestParams {
                secret: params.secret,
                digest_key: params.digest_key,
                context: params.context,
            })
            .map_err(PlatformPathsPortProductError::DeploymentIdentity)?;
        let host_target_digest = self
            .host_target
            .keyed_digest(PlatformPathsKeyedDigestParams {
                secret: params.secret,
                digest_key: params.digest_key,
                context: params.context,
            })?;
        let public_len = INPUT_FINGERPRINT_DESCRIPTOR_HEADER_BYTES
            .checked_add(params.context.len())
            .ok_or(
                PlatformPathsPortProductError::DigestTranscriptLengthOverflow {
                    context_bytes: params.context.len(),
                    payload_bytes: INPUT_FINGERPRINT_DESCRIPTOR_HEADER_BYTES,
                },
            )?;
        let host_form = self.host_target.form_descriptor();
        let mut public_input_bytes = Vec::with_capacity(public_len);
        public_input_bytes.push(self.holder_principal.form_descriptor().wire_code());
        public_input_bytes.push(host_form.path_syntax().wire_code());
        public_input_bytes.push(host_form.architecture().wire_code());
        public_input_bytes.push(host_form.permission_scope().wire_code());
        public_input_bytes.extend_from_slice(params.context);
        let secret_digests = [principal_digest, host_target_digest];
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: PLATFORM_PATHS_INPUT_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &public_input_bytes,
            secret_digests: &secret_digests,
        })
        .map_err(PlatformPathsPortProductError::IdempotencyPrimitive)
    }
}

impl PlatformPathsInvocationEnvelope {
    /// Borrows the inner [`PlatformPathsDiscoveryInput`].
    #[must_use]
    pub const fn input(&self) -> &PlatformPathsDiscoveryInput {
        match self {
            Self::Fresh(input) => input,
        }
    }

    /// Consumes this envelope and returns the owned [`PlatformPathsDiscoveryInput`].
    #[must_use]
    pub fn into_input(self) -> PlatformPathsDiscoveryInput {
        match self {
            Self::Fresh(input) => input,
        }
    }
}

impl PlatformPathsPortPayload {
    /// Returns the narrowed non-`SagaRun` [`ExecutionIdempotencyScopeKind`] carried by `self.execution_key`.
    #[must_use]
    pub const fn execution_scope_kind(&self) -> ExecutionIdempotencyScopeKind {
        self.execution_key.execution_scope_kind()
    }

    /// Borrows the inner [`PlatformPathsDiscoveryInput`] from `self.envelope`.
    #[must_use]
    pub const fn input(&self) -> &PlatformPathsDiscoveryInput {
        self.envelope.input()
    }

    /// Projects [`PlatformPathsInputForms`] from the inner [`PlatformPathsDiscoveryInput`].
    #[must_use]
    pub fn input_forms(&self) -> PlatformPathsInputForms {
        self.envelope.input().input_forms()
    }

    /// Verifies that `self.execution_scope_kind()` is admitted by `declaration.admitted_execution_scopes()`.
    pub fn validate_execution_scope(
        &self,
        declaration: &PlatformPathsMemberDeclaration,
    ) -> PlatformPathsExecutionScopeCheckReturn {
        let scope_kind = self.execution_scope_kind();
        if declaration
            .admitted_execution_scopes()
            .contains(&scope_kind)
        {
            return Ok(scope_kind);
        }
        Err(PlatformPathsPortProductError::UnadmittedExecutionScope { scope_kind })
    }
}
