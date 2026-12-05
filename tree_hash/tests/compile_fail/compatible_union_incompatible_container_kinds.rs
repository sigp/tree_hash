//! A container and a progressive container are two kinds, even with the same one field.
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
struct Plain {
    a: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1))]
struct Progressive {
    a: u8,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Kinds {
    #[tree_hash(selector = "1")]
    Plain(Plain),
    #[tree_hash(selector = "2")]
    Progressive(Progressive),
}

fn main() {}
