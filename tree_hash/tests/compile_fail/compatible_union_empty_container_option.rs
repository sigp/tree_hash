//! A container with no hashed field is not legal SSZ, so it has no shape and a union refuses it.
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
struct Empty {}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Holder {
    #[tree_hash(selector = "1")]
    Empty(Empty),
    #[tree_hash(selector = "2")]
    Number(u8),
}

fn main() {}
