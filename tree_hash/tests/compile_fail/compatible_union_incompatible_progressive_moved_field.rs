//! One field name at two positions of two progressive containers is illegal in one union.
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1, 0, 1))]
struct Square {
    side: u16,
    color: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(0, 1, 1))]
struct MovedSide {
    side: u16,
    color: u8,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Shape {
    #[tree_hash(selector = "1")]
    Square(Square),
    #[tree_hash(selector = "2")]
    Moved(MovedSide),
}

fn main() {}
