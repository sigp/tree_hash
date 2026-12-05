//! Two options that differ only by where the parentheses sit are two types.
use std::marker::PhantomData;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;

/// A type without a declared shape, generic over two parameters.
pub struct Pair<A, B>(PhantomData<(A, B)>);

impl<A, B> TreeHash for Pair<A, B> {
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
enum Grouping {
    #[tree_hash(selector = "1")]
    Left(Pair<(u8, u16), u32>),
    #[tree_hash(selector = "2")]
    Right(Pair<u8, (u16, u32)>),
}

fn main() {}
