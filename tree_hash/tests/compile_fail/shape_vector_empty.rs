//! SSZ forbids Vector[type, 0].
use tree_hash::MerkleShape;

const _: MerkleShape = MerkleShape::vector(&MerkleShape::uint(8), 0);

fn main() {}
