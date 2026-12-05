//! A shape cannot change kind once built: `uint24` is illegal, and so is any edit after the check.
use tree_hash::{MerkleShape, ShapeKind};

const WIDENED: MerkleShape = {
    let mut shape = MerkleShape::uint(8);
    shape.kind = ShapeKind::Uint { bits: 24 };
    shape
};

fn main() {}
