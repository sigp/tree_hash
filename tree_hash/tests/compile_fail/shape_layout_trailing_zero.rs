//! EIP-7495 forbids an active_fields ending in 0.
use tree_hash::{FieldShape, MerkleShape};

const _: MerkleShape =
    MerkleShape::progressive_container(&[true, false], &[FieldShape::new("a", &MerkleShape::uint(8))]);

fn main() {}
