//! A selector cannot be set once built: selector 0 is illegal under EIP-8016.
use tree_hash::{MerkleShape, UnionOptionShape};

const UINT8: MerkleShape = MerkleShape::uint(8);

const ZERO: UnionOptionShape = {
    let mut option = UnionOptionShape::new(1, &UINT8);
    option.selector = 0;
    option
};

fn main() {}
