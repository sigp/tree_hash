//! A union generic over lifetimes only is checked where it is declared.
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Borrowed<'a> {
    #[tree_hash(selector = "1")]
    Small(&'a u8),
    #[tree_hash(selector = "2")]
    Wide(&'a u16),
}

fn main() {}
