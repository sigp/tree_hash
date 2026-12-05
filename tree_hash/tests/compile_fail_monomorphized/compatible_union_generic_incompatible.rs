//! A generic union is checked for each instance whose root is compiled.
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

fn main() {
    // Two `uint8` options are legal, so this instance compiles.
    let legal: Either<u8, u8> = Either::Left(1);
    let _ = legal.tree_hash_root();

    // A `uint8` and a `uint16` option are illegal, and this instance is refused.
    let illegal: Either<u8, u16> = Either::Right(1);
    let _ = illegal.tree_hash_root();
}
