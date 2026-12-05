//! A byte array is one shape however it is spelled: `ByteVector[N]` is `Vector[uint8, N]`.
use alloy_primitives::{Address, FixedBytes, B256};
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Account {
    #[tree_hash(selector = "1")]
    Address(Address),
    #[tree_hash(selector = "2")]
    Array([u8; 20]),
    #[tree_hash(selector = "3")]
    Fixed(FixedBytes<20>),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Root {
    #[tree_hash(selector = "1")]
    Hash(B256),
    #[tree_hash(selector = "2")]
    Array([u8; 32]),
}

fn main() {
    let _ = Account::Address(Address::ZERO).tree_hash_root();
    let _ = Root::Hash(B256::ZERO).tree_hash_root();
}
