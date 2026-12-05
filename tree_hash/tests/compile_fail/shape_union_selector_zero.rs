//! EIP-8016 forbids selector 0.
use tree_hash::{MerkleShape, UnionOptionShape};

const _: MerkleShape =
    MerkleShape::compatible_union(&[UnionOptionShape::new(0, &MerkleShape::uint(8))]);

fn main() {}
