//! A type named `Arc` is not unwrapped: it may be any type, with any shape or none.
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;

mod mine {
    pub struct Arc<T>(pub T);
}

use mine::Arc;

impl<T> TreeHash for Arc<T> {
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
enum Shared {
    #[tree_hash(selector = "1")]
    Wrapped(Arc<u8>),
    #[tree_hash(selector = "2")]
    Bare(u8),
}

fn main() {}
