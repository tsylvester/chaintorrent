//! Shared intra-folder `test-support` builder generation macros for [`super`].

macro_rules! declare_view_builder_from_params {
    (
        @view_only #[derive($($derives:ident),+)]
        $view_ty:ident, $view_overrides:ident, $build_view_fn:ident,
        $params_overrides:ident, $build_params_fn:ident, $invariant_msg:literal,
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty ),+ $(,)? }
    ) => {
        #[doc = concat!("Optional field overrides for [`", stringify!($build_view_fn), "`].")]
        #[derive($($derives),+)]
        pub struct $view_overrides {
            $( $(#[$fmeta])* pub $field: Option<$fty>, )+
        }

        #[doc = concat!("Builds a valid [`", stringify!($view_ty), "`] via [`", stringify!($view_ty), "::try_new`].")]
        #[must_use]
        pub fn $build_view_fn(overrides: $view_overrides) -> $view_ty {
            $view_ty::try_new($build_params_fn($params_overrides {
                $( $field: overrides.$field, )+
            }))
            .expect($invariant_msg)
        }
    };
    (
        with_params_overrides $(#[derive($($derives:ident),+)])?
        $view_ty:ident, $view_overrides:ident, $build_view_fn:ident,
        $params_overrides:ident, $build_params_fn:ident, $invariant_msg:literal,
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty ),+ $(,)? }
    ) => {
        $crate::ledger_views::mock_macros::declare_view_builder_from_params!(
            @both $(#[derive($($derives),+)])?
            $view_ty, $view_overrides, $build_view_fn,
            $params_overrides, $build_params_fn, $invariant_msg,
            { $( $(#[$fmeta])* $field : $fty ),+ }
        );
    };
    (
        @both #[derive($($derives:ident),+)]
        $view_ty:ident, $view_overrides:ident, $build_view_fn:ident,
        $params_overrides:ident, $build_params_fn:ident, $invariant_msg:literal,
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty ),+ $(,)? }
    ) => {
        #[doc = concat!("Optional field overrides for [`", stringify!($build_params_fn), "`].")]
        #[derive($($derives),+)]
        pub struct $params_overrides {
            $( $(#[$fmeta])* pub $field: Option<$fty>, )+
        }

        $crate::ledger_views::mock_macros::declare_view_builder_from_params!(
            @view_only #[derive($($derives),+)]
            $view_ty, $view_overrides, $build_view_fn,
            $params_overrides, $build_params_fn, $invariant_msg,
            { $( $(#[$fmeta])* $field : $fty ),+ }
        );
    };
    (
        @both
        $view_ty:ident, $view_overrides:ident, $build_view_fn:ident,
        $params_overrides:ident, $build_params_fn:ident, $invariant_msg:literal,
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty ),+ $(,)? }
    ) => {
        $crate::ledger_views::mock_macros::declare_view_builder_from_params!(
            @both #[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
            $view_ty, $view_overrides, $build_view_fn,
            $params_overrides, $build_params_fn, $invariant_msg,
            { $( $(#[$fmeta])* $field : $fty ),+ }
        );
    };
    (
        $view_ty:ident, $view_overrides:ident, $build_view_fn:ident,
        $params_overrides:ident, $build_params_fn:ident, $invariant_msg:literal,
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty ),+ $(,)? }
    ) => {
        $crate::ledger_views::mock_macros::declare_view_builder_from_params!(
            @view_only #[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
            $view_ty, $view_overrides, $build_view_fn,
            $params_overrides, $build_params_fn, $invariant_msg,
            { $( $(#[$fmeta])* $field : $fty ),+ }
        );
    };
}
pub(super) use declare_view_builder_from_params;

macro_rules! declare_copy_view_builder_from_params {
    (
        with_params_overrides
        $view_ty:ident, $view_overrides:ident, $build_view_fn:ident,
        $params_overrides:ident, $build_params_fn:ident, $invariant_msg:literal,
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty ),+ $(,)? }
    ) => {
        $crate::ledger_views::mock_macros::declare_view_builder_from_params!(
            @both #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
            $view_ty, $view_overrides, $build_view_fn,
            $params_overrides, $build_params_fn, $invariant_msg,
            { $( $(#[$fmeta])* $field : $fty ),+ }
        );
    };
    (
        $view_ty:ident, $view_overrides:ident, $build_view_fn:ident,
        $params_overrides:ident, $build_params_fn:ident, $invariant_msg:literal,
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty ),+ $(,)? }
    ) => {
        $crate::ledger_views::mock_macros::declare_view_builder_from_params!(
            @view_only #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
            $view_ty, $view_overrides, $build_view_fn,
            $params_overrides, $build_params_fn, $invariant_msg,
            { $( $(#[$fmeta])* $field : $fty ),+ }
        );
    };
}
pub(super) use declare_copy_view_builder_from_params;
