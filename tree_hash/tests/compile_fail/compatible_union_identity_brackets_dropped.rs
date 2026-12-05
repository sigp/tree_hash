//! `Wrap<[u8]>` and `Wrap<u8>` are two types: brackets are part of the type.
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
enum Slices {
    #[tree_hash(selector = "1")]
    Slice(Wrap<[u8]>),
    #[tree_hash(selector = "2")]
    Byte(Wrap<u8>),
}

fn main() {}
