//! EIP-7495 needs one field per set entry: here two set entries and one field.
use tree_hash::{FieldShape, MerkleShape};

const _: MerkleShape = MerkleShape::progressive_container(
    &[true, true],
    &[FieldShape::new("a", &MerkleShape::uint(8))],
);

fn main() {}
