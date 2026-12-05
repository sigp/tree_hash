//! A macro from a second crate, so that a `$crate` path in it names a type of this crate.

use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};

/// A type that declares no shape, named like a type of the crate that calls the macro.
pub struct Number;

impl TreeHash for Number {
    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Container
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("a container is never packed")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("a container is never packed")
    }

    fn tree_hash_root(&self) -> Hash256 {
        Hash256::ZERO
    }
}

/// Declares a compatible union whose first option is this crate's number and second option is given.
#[macro_export]
macro_rules! union_with_number {
    ($name:ident, $other:ty) => {
        #[derive(::tree_hash_derive::TreeHash)]
        #[tree_hash(enum_behaviour = "compatible_union")]
        enum $name {
            #[tree_hash(selector = "1")]
            Here($crate::Number),
            #[tree_hash(selector = "2")]
            There($other),
        }
    };
}

/// Declares a compatible union whose first option wraps this crate's number, and second option is given.
///
/// The wrapper is the caller's: a macro resolves `Wrapper` where it is called.
#[macro_export]
macro_rules! union_with_wrapped_number {
    ($name:ident, $other:ty) => {
        #[derive(::tree_hash_derive::TreeHash)]
        #[tree_hash(enum_behaviour = "compatible_union")]
        enum $name {
            #[tree_hash(selector = "1")]
            Here(Wrapper<$crate::Number>),
            #[tree_hash(selector = "2")]
            There($other),
        }
    };
}

/// Declares a compatible union whose first option holds this crate's number in parentheses, and second option is given.
///
/// The holder is the caller's: a macro resolves `Holder` where it is called.
#[macro_export]
macro_rules! union_with_held_number {
    ($name:ident, $other:ty) => {
        #[derive(::tree_hash_derive::TreeHash)]
        #[tree_hash(enum_behaviour = "compatible_union")]
        enum $name {
            #[tree_hash(selector = "1")]
            Here(Holder<($crate::Number)>),
            #[tree_hash(selector = "2")]
            There($other),
        }
    };
}
