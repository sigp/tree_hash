//! `Wrap<[u8]>` and `Wrap<(u8)>` are two types: brackets are not parentheses.
#![allow(unused_parens, reason = "the parentheses are the spelling under test")]
use std::marker::PhantomData;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;

/// A type without a declared shape, over any type, sized or not.
pub struct Wrap<T: ?Sized>(PhantomData<T>);

impl<T: ?Sized> TreeHash for Wrap<T> {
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
enum Delimiters {
    #[tree_hash(selector = "1")]
    Brackets(Wrap<[u8]>),
    #[tree_hash(selector = "2")]
    Parentheses(Wrap<(u8)>),
}

fn main() {}
