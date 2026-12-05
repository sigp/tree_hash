//! The example of EIP-8016: `CompatibleUnion({1: Square, 2: Circle})` over EIP-7495's shapes.
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1, 0, 1))]
struct Square {
    side: u16,
    color: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(0, 1, 1))]
struct Circle {
    radius: u16,
    color: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(0, 0, 0, 1))]
struct Tail {
    tail: u8,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Shape {
    #[tree_hash(selector = "1")]
    Square(Square),
    #[tree_hash(selector = "2")]
    Circle(Circle),
    #[tree_hash(selector = "3")]
    Tail(Tail),
}

fn main() {
    let _ = Shape::Square(Square { side: 1, color: 2 }).tree_hash_root();
}
