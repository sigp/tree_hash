//! SSZ forbids a container with no fields.
use tree_hash::MerkleShape;

const _: MerkleShape = MerkleShape::container(&[]);

fn main() {}
