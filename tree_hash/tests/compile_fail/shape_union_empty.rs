//! EIP-8016 forbids a union without options.
use tree_hash::MerkleShape;

const _: MerkleShape = MerkleShape::compatible_union(&[]);

fn main() {}
