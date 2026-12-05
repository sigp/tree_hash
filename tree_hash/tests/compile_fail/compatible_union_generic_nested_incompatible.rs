//! A generic union nested in another union is checked through the outer union's shape.
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Either<A: TreeHash, B: TreeHash> {
    #[tree_hash(selector = "1")]
    Left(A),
    #[tree_hash(selector = "2")]
    Right(B),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Outer {
    #[tree_hash(selector = "1")]
    Inner(Either<u8, u16>),
}

fn main() {}
