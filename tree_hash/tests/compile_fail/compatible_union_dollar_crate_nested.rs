//! A `$crate` path inside a wrapper still names a type of the crate that wrote it.
//!
//! The helper's option is `Wrapper<$crate::Number>` over its own number, and this one is over this crate's number.
use std::marker::PhantomData;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};

pub struct Number;

pub struct Wrapper<T, U = ()>(PhantomData<(T, U)>);

impl<T, U> TreeHash for Wrapper<T, U> {
    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Container
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!()
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!()
    }

    fn tree_hash_root(&self) -> Hash256 {
        Hash256::ZERO
    }
}

macro_rules! local_union {
    () => {
        tree_hash_test_helper::union_with_wrapped_number!(Mixed, Wrapper<$crate::Number>);
    };
}

local_union!();

fn main() {}
