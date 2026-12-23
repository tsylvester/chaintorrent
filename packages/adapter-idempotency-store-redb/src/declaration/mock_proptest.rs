//! Multi-sample seeded `proptest` generator for [`RedbIdempotencyStoreDeclaration`].

#![allow(clippy::expect_used)]

use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;

use crate::settings::arb_redb_idempotency_store_settings;

use super::interface::RedbIdempotencyStoreDeclaration;
use super::mock::build_redb_idempotency_store_declaration;

/// Multi-sample seeded `proptest` strategy generating both `StaticFullCapability` and `HolderScoped` [`RedbIdempotencyStoreDeclaration`] values over [`arb_redb_idempotency_store_settings`].
pub fn arb_redb_idempotency_store_declaration() -> BoxedStrategy<RedbIdempotencyStoreDeclaration> {
    let static_decl = Just(build_redb_idempotency_store_declaration(Default::default()));
    let holder_scoped = arb_redb_idempotency_store_settings().prop_map(|settings| {
        build_redb_idempotency_store_declaration(Default::default())
            .narrow_for_holder_settings(&settings)
            .expect(
                "admitted RedbIdempotencyStoreSettings always narrows cleanly from static ceiling",
            )
    });

    prop_oneof![1 => static_decl, 4 => holder_scoped].boxed()
}
