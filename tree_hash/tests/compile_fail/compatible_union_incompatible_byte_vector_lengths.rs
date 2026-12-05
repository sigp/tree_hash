//! Byte vectors of two lengths have incompatible Merkleization, however each is spelled.
use alloy_primitives::Address;
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Key {
    #[tree_hash(selector = "1")]
    Address(Address),
    #[tree_hash(selector = "2")]
    Root([u8; 32]),
}

fn main() {}
