//! Options of one type are compatible with each other, whether their shape is declared or not.
#![allow(unused_parens, reason = "the parentheses are the spelling under test")]
use std::marker::PhantomData;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;

struct Undescribed;

impl TreeHash for Undescribed {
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

/// A generic type that declares no shape.
struct Wrapper<T>(PhantomData<T>);

impl<T> TreeHash for Wrapper<T> {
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

// `> >` and `>>` close the same two generic lists.
#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Spaced {
    #[tree_hash(selector = "1")]
    Joined(Wrapper<Wrapper<u8>>),
    #[tree_hash(selector = "2")]
    Apart(Wrapper<Wrapper<u8> >),
}

// A borrow, parentheses and a raw identifier spell the same type.
#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Spellings<'a> {
    #[tree_hash(selector = "1")]
    Bare(Undescribed),
    #[tree_hash(selector = "2")]
    Borrowed(&'a Undescribed),
    #[tree_hash(selector = "3")]
    Parenthesized((Undescribed)),
    #[tree_hash(selector = "4")]
    Raw(r#Undescribed),
}

// A type substituted inside another substituted type is still the type written out.
macro_rules! wrapped_union {
    ($name:ident, $ty:ty) => {
        nested_union!($name, Wrapper<$ty>);
    };
}

macro_rules! nested_union {
    ($name:ident, $ty:ty) => {
        #[derive(TreeHash)]
        #[tree_hash(enum_behaviour = "compatible_union")]
        enum $name {
            #[tree_hash(selector = "1")]
            Substituted($ty),
            #[tree_hash(selector = "2")]
            Written(Wrapper<Undescribed>),
        }
    };
}

wrapped_union!(NestedSubstitution, Undescribed);

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Numbers {
    #[tree_hash(selector = "1")]
    First(u8),
    #[tree_hash(selector = "2")]
    Second(u8),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Opaques {
    #[tree_hash(selector = "1")]
    First(Undescribed),
    #[tree_hash(selector = "2")]
    Second(Undescribed),
}

// A type substituted by a macro is the same type as the one written out.
macro_rules! substituted_union {
    ($name:ident, $ty:ty) => {
        #[derive(TreeHash)]
        #[tree_hash(enum_behaviour = "compatible_union")]
        enum $name {
            #[tree_hash(selector = "1")]
            Substituted($ty),
            #[tree_hash(selector = "2")]
            Written(Undescribed),
        }
    };
}

substituted_union!(Substituted, Undescribed);

fn main() {
    assert_ne!(
        Numbers::First(1).tree_hash_root(),
        Numbers::Second(1).tree_hash_root()
    );
    assert_ne!(
        Opaques::First(Undescribed).tree_hash_root(),
        Opaques::Second(Undescribed).tree_hash_root()
    );
    assert_ne!(
        Spaced::Joined(Wrapper(PhantomData)).tree_hash_root(),
        Spaced::Apart(Wrapper(PhantomData)).tree_hash_root()
    );
    assert_ne!(
        Spellings::Bare(Undescribed).tree_hash_root(),
        Spellings::Borrowed(&Undescribed).tree_hash_root()
    );
    assert_ne!(
        Spellings::Parenthesized(Undescribed).tree_hash_root(),
        Spellings::Raw(Undescribed).tree_hash_root()
    );
    assert_ne!(
        NestedSubstitution::Substituted(Wrapper(PhantomData)).tree_hash_root(),
        NestedSubstitution::Written(Wrapper(PhantomData)).tree_hash_root()
    );
    assert_ne!(
        Substituted::Substituted(Undescribed).tree_hash_root(),
        Substituted::Written(Undescribed).tree_hash_root()
    );
}
