//! Two `$crate` paths from two crates name two types, however alike their tokens are.
//!
//! Neither type declares a shape, so only type identity could accept the pair, and `$crate` has none.
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};

pub struct Number;

impl TreeHash for Number {
    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Container
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!()
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!()
    }

    fn tree_hash_root(&self) -> Hash256 {
        Hash256::ZERO
    }
}

macro_rules! local_union {
    () => {
        tree_hash_test_helper::union_with_number!(Mixed, $crate::Number);
    };
}

local_union!();

fn main() {}
