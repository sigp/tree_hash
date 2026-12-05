//! Two fields of a progressive container cannot share a name.
use tree_hash::{FieldShape, MerkleShape};

const _: MerkleShape = MerkleShape::progressive_container(
    &[true, true],
    &[
        FieldShape::new("a", &MerkleShape::uint(8)),
        FieldShape::new("a", &MerkleShape::uint(8)),
    ],
);

fn main() {}
