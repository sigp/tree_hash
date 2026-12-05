//! An option whose type declares no Merkle shape cannot be checked, so the union is refused.
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;

struct Undescribed;

impl TreeHash for Undescribed {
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

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Either {
    #[tree_hash(selector = "1")]
    Undescribed(Undescribed),
    #[tree_hash(selector = "2")]
    Number(u8),
}

fn main() {}
