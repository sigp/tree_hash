//! Literals are part of type identity: `[u8; 4]` and `[u8; 5]` make two wrapper types.
use std::marker::PhantomData;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;

pub struct Undescribed;

pub struct Wrapper<T>(PhantomData<T>);

impl TreeHash for Undescribed {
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

impl<T> TreeHash for Wrapper<T> {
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
enum Lengths {
    #[tree_hash(selector = "1")]
    Four(Wrapper<[u8; 4]>),
    #[tree_hash(selector = "2")]
    Five(Wrapper<[u8; 5]>),
}

fn main() {}
