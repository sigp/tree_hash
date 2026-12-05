//! `Two<(u8), u16>` and `Two<(u8, u16)>` are two types: where a group closes is part of the type.
#![allow(unused_parens, reason = "the parentheses are the spelling under test")]
use std::marker::PhantomData;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;

/// A type without a declared shape, whose second parameter defaults to the unit type.
pub struct Two<A, B = ()>(PhantomData<(A, B)>);

impl<A, B> TreeHash for Two<A, B> {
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

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Closing {
    #[tree_hash(selector = "1")]
    Early(Two<(u8), u16>),
    #[tree_hash(selector = "2")]
    Late(Two<(u8, u16)>),
}

fn main() {}
