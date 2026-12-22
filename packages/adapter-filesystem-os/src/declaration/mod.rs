//! Static `FilesystemDeclaration` (`FilesystemIdentifier::Os`) across ten holder scopes, five path forms, and `compensable`/`resumable` finality modes with zero `idempotency-store-port` inner selection over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`filesystem_port::declaration`].
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::merkle_commitment`]
//! - [`filesystem_port::declaration`]
