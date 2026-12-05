//! A field cannot be renamed once built: a rename could repeat a name its constructor refused.
use tree_hash::{FieldShape, MerkleShape};

const UINT8: MerkleShape = MerkleShape::uint(8);

const RENAMED: FieldShape = {
    let mut field = FieldShape::new("a", &UINT8);
    field.name = "b";
    field
};

fn main() {}
