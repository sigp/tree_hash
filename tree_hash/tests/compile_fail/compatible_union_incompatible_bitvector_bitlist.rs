//! A bitvector and a bitlist of one capacity have incompatible Merkleization.
use ssz::{BitList, BitVector};
use tree_hash_derive::TreeHash;
use typenum::U8;

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Bits {
    #[tree_hash(selector = "1")]
    Vector(BitVector<U8>),
    #[tree_hash(selector = "2")]
    List(BitList<U8>),
}

fn main() {}
