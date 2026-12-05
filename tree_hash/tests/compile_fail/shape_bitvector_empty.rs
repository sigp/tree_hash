//! SSZ forbids Bitvector[0].
use tree_hash::MerkleShape;

const _: MerkleShape = MerkleShape::bitvector(0);

fn main() {}
