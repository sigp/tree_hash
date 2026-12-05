//! A basic type and a list have incompatible Merkleization.
use tree_hash::{Hash256, MerkleShape, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;

/// A bounded list declaring its shape, as a downstream list type would.
struct List<T, const N: usize>(Vec<T>);

impl<T: TreeHash, const N: usize> TreeHash for List<T, N> {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::list(T::MERKLE_SHAPE, N);

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::List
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
enum Value {
    #[tree_hash(selector = "1")]
    One(u8),
    #[tree_hash(selector = "2")]
    Many(List<u8, 4>),
}

fn main() {}
