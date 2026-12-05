//! Two fields of a container cannot share a name.
use tree_hash::{FieldShape, MerkleShape};

const _: MerkleShape = MerkleShape::container(&[
    FieldShape::new("a", &MerkleShape::uint(8)),
    FieldShape::new("a", &MerkleShape::uint(16)),
]);

fn main() {}
