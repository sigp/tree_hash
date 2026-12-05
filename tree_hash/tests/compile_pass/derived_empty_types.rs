//! Types that are not legal SSZ, but compile and hash, still derive: their shape is opaque.
//!
//! None of them is used in a union, so nothing asks whether their Merkleization is compatible.
#![allow(dead_code, reason = "the fields exist to be hashed, never read")]
use alloy_primitives::FixedBytes;
use ssz::BitVector;
use tree_hash::{ShapeKind, TreeHash};
use tree_hash_derive::TreeHash;
use typenum::U0;

#[derive(TreeHash)]
struct Empty {}

#[derive(TreeHash)]
struct Unit;

#[derive(TreeHash)]
struct AllSkipped {
    #[tree_hash(skip_hashing)]
    cache: u64,
}

#[derive(TreeHash)]
struct EmptyVectors {
    array: [u8; 0],
    bytes: FixedBytes<0>,
    bits: BitVector<U0>,
}

fn main() {
    // A container with no hashed field keeps the opaque shape.
    assert!(matches!(Empty::MERKLE_SHAPE.kind(), ShapeKind::Opaque));
    assert!(matches!(Unit::MERKLE_SHAPE.kind(), ShapeKind::Opaque));
    assert!(matches!(AllSkipped::MERKLE_SHAPE.kind(), ShapeKind::Opaque));

    // An empty vector keeps the opaque shape, inside a container that has one.
    assert!(matches!(<[u8; 0]>::MERKLE_SHAPE.kind(), ShapeKind::Opaque));
    assert!(matches!(FixedBytes::<0>::MERKLE_SHAPE.kind(), ShapeKind::Opaque));
    assert!(matches!(BitVector::<U0>::MERKLE_SHAPE.kind(), ShapeKind::Opaque));
    assert!(matches!(EmptyVectors::MERKLE_SHAPE.kind(), ShapeKind::Container { .. }));

    // Each still hashes, as it did before shapes existed.
    let _ = Empty {}.tree_hash_root();
    let _ = Unit.tree_hash_root();
    let _ = AllSkipped { cache: 1 }.tree_hash_root();
    let _ = EmptyVectors {
        array: [],
        bytes: FixedBytes::ZERO,
        bits: BitVector::new(),
    }
    .tree_hash_root();
}
