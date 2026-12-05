//! A compatible union over `uint8` and `uint16` is illegal: the two widths pack differently.
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Number {
    #[tree_hash(selector = "1")]
    Small(u8),
    #[tree_hash(selector = "2")]
    Wide(u16),
}

fn main() {}
