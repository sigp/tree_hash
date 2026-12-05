//! EIP-7495 forbids more than 256 active_fields entries: here 257, the last one set.
use tree_hash::{FieldShape, MerkleShape};

const LAYOUT: [bool; 257] = {
    let mut layout = [false; 257];
    layout[256] = true;
    layout
};

const _: MerkleShape =
    MerkleShape::progressive_container(&LAYOUT, &[FieldShape::new("a", &MerkleShape::uint(8))]);

fn main() {}
