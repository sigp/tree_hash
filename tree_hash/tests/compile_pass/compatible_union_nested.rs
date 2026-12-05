//! Unions nest: a union of unions, and a container holding a union, are checked level by level.
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1, 0, 1))]
struct Square {
    side: u16,
    color: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1, 0, 1))]
struct SquareRestated {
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
#[tree_hash(enum_behaviour = "compatible_union")]
enum Shape {
    #[tree_hash(selector = "1")]
    Square(Square),
    #[tree_hash(selector = "2")]
    Circle(Circle),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum ShapeRestated {
    #[tree_hash(selector = "3")]
    Square(SquareRestated),
    #[tree_hash(selector = "4")]
    Circle(Circle),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum NestedShape {
    #[tree_hash(selector = "1")]
    Shape(Shape),
    #[tree_hash(selector = "2")]
    Restated(ShapeRestated),
}

#[derive(TreeHash)]
struct UnionHolder {
    tag: u8,
    body: Shape,
}

#[derive(TreeHash)]
struct RestatedUnionHolder {
    tag: u8,
    body: ShapeRestated,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Holders {
    #[tree_hash(selector = "1")]
    Holder(UnionHolder),
    #[tree_hash(selector = "2")]
    Restated(RestatedUnionHolder),
}

fn main() {
    let square = Square { side: 1, color: 2 };
    let _ = NestedShape::Shape(Shape::Square(square)).tree_hash_root();
    let circle = Circle {
        radius: 1,
        color: 2,
    };
    let holder = UnionHolder {
        tag: 1,
        body: Shape::Circle(circle),
    };
    let _ = Holders::Holder(holder).tree_hash_root();
}
