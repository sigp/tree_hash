//! `Wrapper<a::B>` and `Wrapper<a, B>` are two types: a path is not a list of arguments.
//!
//! Here `a` is a type parameter, so `a::B` is its associated type and `a, B` are two arguments.
#![allow(non_camel_case_types, reason = "the parameter is spelled `a` to mirror the path `a::B`")]
use std::marker::PhantomData;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;

pub trait HasB {
    type B;
}

pub struct B;

pub struct Number;

impl HasB for Number {
    type B = B;
}

pub struct Wrapper<T, U = ()>(PhantomData<(T, U)>);

impl<T, U> TreeHash for Wrapper<T, U> {
    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Container
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!()
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!()
    }

    fn tree_hash_root(&self) -> Hash256 {
        Hash256::ZERO
    }
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Spellings<a: HasB> {
    #[tree_hash(selector = "1")]
    Path(Wrapper<a::B>),
    #[tree_hash(selector = "2")]
    Arguments(Wrapper<a, B>),
}

fn main() {
    let value: Spellings<Number> = Spellings::Path(Wrapper(PhantomData));
    let _ = value.tree_hash_root();
}
