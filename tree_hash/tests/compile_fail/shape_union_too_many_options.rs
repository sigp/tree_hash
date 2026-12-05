//! EIP-8016 allows at most 127 options, one per selector.
use tree_hash::{MerkleShape, UnionOptionShape};

const UINT8: MerkleShape = MerkleShape::uint(8);

const OPTIONS: [UnionOptionShape; 128] = [UnionOptionShape::new(1, &UINT8); 128];

const _: MerkleShape = MerkleShape::compatible_union(&OPTIONS);

fn main() {}
