//! Two options of a union cannot share a selector.
use tree_hash::{MerkleShape, UnionOptionShape};

const _: MerkleShape = MerkleShape::compatible_union(&[
    UnionOptionShape::new(3, &MerkleShape::uint(8)),
    UnionOptionShape::new(3, &MerkleShape::uint(8)),
]);

fn main() {}
