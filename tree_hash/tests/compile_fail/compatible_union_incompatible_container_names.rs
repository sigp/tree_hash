//! Two containers with different field names have incompatible Merkleization.
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
struct Pair {
    a: u16,
    b: u8,
}

#[derive(TreeHash)]
struct PairRenamed {
    a: u16,
    c: u8,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Either {
    #[tree_hash(selector = "1")]
    Pair(Pair),
    #[tree_hash(selector = "2")]
    Renamed(PairRenamed),
}

fn main() {}
