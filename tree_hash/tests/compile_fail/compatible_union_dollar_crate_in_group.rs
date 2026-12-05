//! A `$crate` path inside parentheses still names a type of the crate that wrote it.
//!
//! The helper's option is `Holder<($crate::Number)>` over its own number, and this one is over this crate's number.
#![allow(unused_parens, reason = "the parentheses are the spelling under test")]
use std::marker::PhantomData;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};

pub struct Number;

/// A type without a declared shape.
pub struct Holder<T>(PhantomData<T>);

impl<T> TreeHash for Holder<T> {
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
        tree_hash_test_helper::union_with_held_number!(Mixed, Holder<($crate::Number)>);
    };
}

local_union!();

fn main() {}
