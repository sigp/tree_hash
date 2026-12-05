//! A union of unions is illegal when one option of an inner union clashes with another's.
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Small {
    #[tree_hash(selector = "1")]
    A(u8),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Wide {
    #[tree_hash(selector = "1")]
    A(u16),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Outer {
    #[tree_hash(selector = "1")]
    Small(Small),
    #[tree_hash(selector = "2")]
    Wide(Wide),
}

fn main() {}
