//! A generic union compiles for every instance whose options are compatible.
use std::sync::Arc;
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
    let numbers: Either<u64, usize> = Either::Left(1);
    let _ = numbers.tree_hash_root();
    let shared: Either<Arc<u16>, u16> = Either::Right(1);
    let _ = shared.tree_hash_root();
    let bytes: Either<[u8; 20], alloy_primitives::Address> = Either::Left([0; 20]);
    let _ = bytes.tree_hash_root();
}
