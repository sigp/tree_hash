//! EIP-7495 forbids an empty active_fields.
use tree_hash::MerkleShape;

const _: MerkleShape = MerkleShape::progressive_container(&[], &[]);

fn main() {}
