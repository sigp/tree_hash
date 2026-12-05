//! Containers naming the same fields in the same order, with compatible types, are compatible.
use ssz::{BitList, BitVector};
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;
use typenum::U8;

#[derive(TreeHash)]
struct Pair {
    a: u16,
    b: [u8; 4],
}

#[derive(TreeHash)]
struct PairRestated {
    a: u16,
    b: [u8; 4],
    #[tree_hash(skip_hashing)]
    #[allow(dead_code, reason = "the field shows that a skipped field takes no part in the shape")]
    cache: u64,
}

#[derive(TreeHash)]
struct Bits {
    vector: BitVector<U8>,
    list: BitList<U8>,
}

#[derive(TreeHash)]
struct BitsRestated {
    vector: BitVector<U8>,
    list: BitList<U8>,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Pairs {
    #[tree_hash(selector = "1")]
    Pair(Pair),
    #[tree_hash(selector = "2")]
    Restated(PairRestated),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum AllBits {
    #[tree_hash(selector = "1")]
    Bits(Bits),
    #[tree_hash(selector = "2")]
    Restated(BitsRestated),
}

fn main() {
    let _ = Pairs::Pair(Pair { a: 1, b: [2; 4] }).tree_hash_root();
    let _ = AllBits::Bits(Bits {
        vector: BitVector::new(),
        list: BitList::with_capacity(8).unwrap(),
    })
    .tree_hash_root();
}
