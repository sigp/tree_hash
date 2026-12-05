//! A derived container whose fields sit behind `Box` and `Rc` hashes as the values they point to.
use std::rc::Rc;
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
struct Pointers {
    boxed: Box<u64>,
    shared: Rc<u64>,
}

#[derive(TreeHash)]
struct Values {
    boxed: u64,
    shared: u64,
}

fn main() {
    let pointers = Pointers {
        boxed: Box::new(1),
        shared: Rc::new(2),
    };
    let values = Values {
        boxed: 1,
        shared: 2,
    };
    assert_eq!(pointers.tree_hash_root(), values.tree_hash_root());
    assert_eq!(Pointers::MERKLE_SHAPE, Values::MERKLE_SHAPE);
}
