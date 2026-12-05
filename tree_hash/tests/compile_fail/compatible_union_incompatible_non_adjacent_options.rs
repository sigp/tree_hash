//! Every pair of options is checked, not only neighbours: here only options 1 and 3 clash.
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1, 0, 1))]
struct Square {
    side: u16,
    color: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(0, 0, 0, 1))]
struct Tail {
    tail: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1))]
struct Shade {
    shade: u8,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Shape {
    #[tree_hash(selector = "1")]
    Square(Square),
    #[tree_hash(selector = "2")]
    Tail(Tail),
    #[tree_hash(selector = "3")]
    Shade(Shade),
}

fn main() {}
