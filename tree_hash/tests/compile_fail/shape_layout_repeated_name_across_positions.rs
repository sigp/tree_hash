//! A layout repeating a name at two positions is refused, so the relation stays symmetric.
//!
//! Against the layout `(0, 1)` holding `x`, this one would answer one way and the reverse another.
use tree_hash::{FieldShape, MerkleShape};

const UINT8: MerkleShape = MerkleShape::uint(8);
const UINT16: MerkleShape = MerkleShape::uint(16);

const REPEATED: MerkleShape = MerkleShape::progressive_container(
    &[true, true],
    &[FieldShape::new("x", &UINT16), FieldShape::new("x", &UINT8)],
);

fn main() {}
