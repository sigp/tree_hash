//! Two containers with the same field names in another order have incompatible Merkleization.
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
struct Pair {
    a: u16,
    b: u16,
}

#[derive(TreeHash)]
struct PairReordered {
    b: u16,
    a: u16,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Either {
    #[tree_hash(selector = "1")]
    Pair(Pair),
    #[tree_hash(selector = "2")]
    Reordered(PairReordered),
}

fn main() {}
