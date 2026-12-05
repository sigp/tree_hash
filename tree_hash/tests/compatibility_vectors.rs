//! Conformance vectors for compatible Merkleization, per EIP-8016.
//!
//! The pairs come from `tests/test_union_compatibility.py` of ethereum/ssz-specs at commit
//! 8bdebc4, under the same names.
//! Every pair with a Rust counterpart is ported.
//!
//! Each Python class is a Rust type here, and its shape comes from the impls and the derive.
//! The bounded sequence types of this file are local helpers, as a downstream crate would write them.
//! Their cases test the relation and those helpers, not a sequence type of this crate.
//!
//! A Python subclass that only renames a type is a distinct `Named` type with the same shape.
//!
//! A Python type that declares no shape is a type without a declared shape here.
//! The reference answers false for it, and this crate answers unknown: both refuse the union.
//!
//! Python cases with no Rust counterpart are not ported:
//!
//! - a bitvector or a list that declares no capacity, since every Rust bitfield and list has one;
//! - a type declaring no shape compared with itself, which the derive settles by type tokens;
//! - a layout rewritten after declaration, since a derived layout is fixed at compile time.
//!   An illegal hand-written layout is covered by its own vectors instead.

#![allow(dead_code, reason = "the types exist for their shapes alone")]

use alloy_primitives::{B256, U256};
use ssz::{BitList, BitVector, ProgressiveBitList};
use std::marker::PhantomData;
use tree_hash::{
    Compatibility, FieldShape, Hash256, MerkleShape, PackedEncoding, ShapeKind, TreeHash,
    TreeHashType, UnionOptionShape,
};
use tree_hash_derive::TreeHash;
use typenum::{U4, U8};

use Compatibility::{Compatible, Incompatible, Unknown};

/// A second spelling of `T`: another Rust type with the same shape.
struct Named<T, const TAG: u8>(PhantomData<T>);

/// `Vector[T, N]`, as a downstream vector type would declare it.
struct Vector<T, const N: usize>(PhantomData<T>);

/// `List[T, N]`, as a downstream list type would declare it.
struct List<T, const N: usize>(PhantomData<T>);

/// `ByteList[N]`, which SSZ defines as `List[byte, N]`.
struct ByteList<const N: usize>;

/// `ProgressiveList[T]`, with an optional bound that never reaches the tree.
struct ProgressiveList<T, const LIMIT: usize = 0>(PhantomData<T>);

/// A type that declares no shape.
struct Undeclared;

impl<T: TreeHash, const TAG: u8> TreeHash for Named<T, TAG> {
    const MERKLE_SHAPE: &'static MerkleShape = T::MERKLE_SHAPE;

    fn tree_hash_type() -> TreeHashType {
        T::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("only the shape is read")
    }

    fn tree_hash_packing_factor() -> usize {
        T::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> Hash256 {
        unreachable!("only the shape is read")
    }
}

impl<T: TreeHash, const N: usize> TreeHash for Vector<T, N> {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::vector(T::MERKLE_SHAPE, N);

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Vector
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("only the shape is read")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("only the shape is read")
    }

    fn tree_hash_root(&self) -> Hash256 {
        unreachable!("only the shape is read")
    }
}

impl<T: TreeHash, const N: usize> TreeHash for List<T, N> {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::list(T::MERKLE_SHAPE, N);

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::List
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("only the shape is read")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("only the shape is read")
    }

    fn tree_hash_root(&self) -> Hash256 {
        unreachable!("only the shape is read")
    }
}

impl<const N: usize> TreeHash for ByteList<N> {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::list(u8::MERKLE_SHAPE, N);

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::List
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("only the shape is read")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("only the shape is read")
    }

    fn tree_hash_root(&self) -> Hash256 {
        unreachable!("only the shape is read")
    }
}

impl<T: TreeHash, const LIMIT: usize> TreeHash for ProgressiveList<T, LIMIT> {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::progressive_list(T::MERKLE_SHAPE);

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::List
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("only the shape is read")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("only the shape is read")
    }

    fn tree_hash_root(&self) -> Hash256 {
        unreachable!("only the shape is read")
    }
}

impl TreeHash for Undeclared {
    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Container
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("only the shape is read")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("only the shape is read")
    }

    fn tree_hash_root(&self) -> Hash256 {
        unreachable!("only the shape is read")
    }
}

type Selector = Named<u8, 1>;
type Balance = Named<U256, 2>;
type Flag = Named<bool, 3>;
type Byte = Named<u8, 4>;

type Bytes4 = [u8; 4];
type Bytes4Alias = Named<Bytes4, 5>;
type Bytes8 = [u8; 8];
type ByteList4 = ByteList<4>;
type ByteList4Alias = Named<ByteList4, 6>;
type ByteList8 = ByteList<8>;
type Uint8Vector4 = Vector<u8, 4>;
type Uint8Vector8 = Vector<u8, 8>;
type Uint8List4 = List<u8, 4>;
type Uint8List8 = List<u8, 8>;
type OpaqueByteVector4 = Vector<Byte, 4>;
type OpaqueByteList4 = List<Byte, 4>;
type OpaqueByteProgressiveList = ProgressiveList<Byte>;
type BooleanVector4 = Vector<bool, 4>;
type BooleanList4 = List<bool, 4>;
type Chunk = [u8; 32];
type Root = B256;

type BitVector4 = BitVector<U4>;
type BitVector4Alias = Named<BitVector4, 7>;
type BitVector8 = BitVector<U8>;
type BitList4 = BitList<U4>;
type BitList4Alias = Named<BitList4, 8>;
type BitList8 = BitList<U8>;
type Flags = Named<ProgressiveBitList, 9>;
type BoundedFlags = Named<ProgressiveBitList, 10>;

type Uint16Vector4 = Vector<u16, 4>;
type Uint16Vector4Alias = Named<Uint16Vector4, 11>;
type Uint16Vector8 = Vector<u16, 8>;
type Uint32Vector4 = Vector<u32, 4>;
type SquareVector4 = Vector<Square, 4>;
type CircleVector4 = Vector<Circle, 4>;
type WideColorVector4 = Vector<WideColor, 4>;
type Uint16List4 = List<u16, 4>;
type Uint16List4Alias = Named<Uint16List4, 12>;
type Uint16List8 = List<u16, 8>;
type Uint32List4 = List<u32, 4>;
type SquareList4 = List<Square, 4>;
type CircleList4 = List<Circle, 4>;
type WideColorList4 = List<WideColor, 4>;
type SquareList8 = List<Square, 8>;
type Uint16ProgressiveList = ProgressiveList<u16>;
type Uint16ProgressiveListAlias = Named<Uint16ProgressiveList, 13>;
type Uint32ProgressiveList = ProgressiveList<u32>;
type Uint16ProgressiveList3 = ProgressiveList<u16, 3>;
type Uint16ProgressiveList8 = ProgressiveList<u16, 8>;
type Uint8ProgressiveList = ProgressiveList<u8>;
type SquareProgressiveList = ProgressiveList<Square>;
type CircleProgressiveList = ProgressiveList<Circle>;
type WideColorProgressiveList = ProgressiveList<WideColor>;

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1, 0, 1))]
struct Square {
    side: u16,
    color: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1, 0, 1))]
struct SquareRestated {
    side: u16,
    color: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(0, 1, 1))]
struct Circle {
    radius: u16,
    color: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(0, 1, 1))]
struct WideColor {
    radius: u16,
    color: u16,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1))]
struct Shade {
    shade: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1))]
struct WideShade {
    shade: u16,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(0, 0, 0, 1))]
struct Tail {
    tail: u8,
}

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(0, 1, 1))]
struct MovedSide {
    side: u16,
    color: u8,
}

#[derive(TreeHash)]
struct Pair {
    a: u16,
    b: u8,
}

#[derive(TreeHash)]
struct PairAlias {
    a: u16,
    b: u8,
}

#[derive(TreeHash)]
struct PairRenamed {
    a: u16,
    c: u8,
}

#[derive(TreeHash)]
struct PairReordered {
    b: u8,
    a: u16,
}

#[derive(TreeHash)]
struct PairWidened {
    a: u16,
    b: u16,
}

#[derive(TreeHash)]
struct PairExtended {
    a: u16,
    b: u8,
    c: u8,
}

#[derive(TreeHash)]
struct SquareHolder {
    tag: u8,
    shape: Square,
}

#[derive(TreeHash)]
struct CircleHolder {
    tag: u8,
    shape: Circle,
}

#[derive(TreeHash)]
struct WideColorHolder {
    tag: u8,
    shape: WideColor,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Shape {
    #[tree_hash(selector = "1")]
    Square(Square),
    #[tree_hash(selector = "2")]
    Circle(Circle),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum ShapeRestated {
    #[tree_hash(selector = "3")]
    Square(SquareRestated),
    #[tree_hash(selector = "4")]
    Circle(Circle),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum SquareOnly {
    #[tree_hash(selector = "5")]
    Square(Square),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum NumberUnion {
    #[tree_hash(selector = "1")]
    Numbers(Uint16List4),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum NestedShape {
    #[tree_hash(selector = "1")]
    Shape(Shape),
    #[tree_hash(selector = "2")]
    SquareOnly(SquareOnly),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum NestedShapeAlias {
    #[tree_hash(selector = "6")]
    Shape(ShapeRestated),
    #[tree_hash(selector = "7")]
    SquareOnly(SquareOnly),
}

#[derive(TreeHash)]
struct UnionHolder {
    tag: u8,
    body: Shape,
}

#[derive(TreeHash)]
struct RestatedUnionHolder {
    tag: u8,
    body: ShapeRestated,
}

#[derive(TreeHash)]
struct NumberUnionHolder {
    tag: u8,
    body: NumberUnion,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum UndeclaredOnly {
    #[tree_hash(selector = "1")]
    Undeclared(Undeclared),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum SquareOrTail {
    #[tree_hash(selector = "1")]
    Square(Square),
    #[tree_hash(selector = "2")]
    Tail(Tail),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum ShadeOrTail {
    #[tree_hash(selector = "1")]
    Shade(Shade),
    #[tree_hash(selector = "2")]
    Tail(Tail),
}

/// The shape a type declares.
fn shape<T: TreeHash>() -> &'static MerkleShape {
    T::MERKLE_SHAPE
}

/// Asserts the relation answers as expected, and answers alike with the operands swapped.
fn assert_relation(left: &MerkleShape, right: &MerkleShape, expected: Compatibility) {
    assert_eq!(
        left.compatibility(right),
        expected,
        "{left:?} against {right:?}"
    );
    assert_eq!(
        right.compatibility(left),
        expected,
        "{right:?} against {left:?}"
    );
}

/// Asserts every case of a table, naming the failing one.
fn assert_cases(cases: &[(&str, &MerkleShape, &MerkleShape, Compatibility)]) {
    for (id, left, right, expected) in cases {
        assert_eq!(left.compatibility(right), *expected, "{id}");
        assert_eq!(right.compatibility(left), *expected, "{id}, swapped");
    }
}

#[test]
fn a_type_is_compatible_with_itself() {
    // Rule 1 of EIP-8016, for every kind of type with a declared shape.
    assert_cases(&[
        (
            "uint8_with_itself",
            shape::<u8>(),
            shape::<u8>(),
            Compatible,
        ),
        (
            "byte_vector_with_itself",
            shape::<Bytes4>(),
            shape::<Bytes4>(),
            Compatible,
        ),
        (
            "bitvector_with_itself",
            shape::<BitVector4>(),
            shape::<BitVector4>(),
            Compatible,
        ),
        (
            "progressive_container_with_itself",
            shape::<Square>(),
            shape::<Square>(),
            Compatible,
        ),
        (
            "container_with_itself",
            shape::<Pair>(),
            shape::<Pair>(),
            Compatible,
        ),
        (
            "union_with_itself",
            shape::<Shape>(),
            shape::<Shape>(),
            Compatible,
        ),
        (
            "progressive_bitlist_with_itself",
            shape::<ProgressiveBitList>(),
            shape::<ProgressiveBitList>(),
            Compatible,
        ),
    ]);
}

#[test]
fn basic_types_answer_for_their_width() {
    // A uint answers for its width, a boolean for being one, and never across the two.
    assert_cases(&[
        (
            "uint8_and_a_named_uint8",
            shape::<u8>(),
            shape::<Selector>(),
            Compatible,
        ),
        (
            "uint256_and_a_named_uint256",
            shape::<U256>(),
            shape::<Balance>(),
            Compatible,
        ),
        (
            "uint8_and_uint16",
            shape::<u8>(),
            shape::<u16>(),
            Incompatible,
        ),
        (
            "uint16_and_uint32",
            shape::<u16>(),
            shape::<u32>(),
            Incompatible,
        ),
        (
            "boolean_and_a_named_boolean",
            shape::<bool>(),
            shape::<Flag>(),
            Compatible,
        ),
        (
            "uint8_and_boolean",
            shape::<u8>(),
            shape::<bool>(),
            Incompatible,
        ),
        (
            "opaque_eight_bit_data_and_uint8",
            shape::<Byte>(),
            shape::<u8>(),
            Compatible,
        ),
    ]);
}

#[test]
fn byte_arrays_are_aliases_of_byte_sequences() {
    // `ByteVector[N]` is `Vector[byte, N]`, `ByteList[N]` is `List[byte, N]`, and `byte` is `uint8`.
    assert_cases(&[
        (
            "byte_vector_and_its_uint8_spelling",
            shape::<Bytes4>(),
            shape::<Uint8Vector4>(),
            Compatible,
        ),
        (
            "two_spellings_of_one_byte_vector",
            shape::<Bytes4>(),
            shape::<Bytes4Alias>(),
            Compatible,
        ),
        (
            "byte_vectors_of_two_widths",
            shape::<Bytes4>(),
            shape::<Bytes8>(),
            Incompatible,
        ),
        (
            "byte_vector_and_a_wider_uint8_vector",
            shape::<Bytes4>(),
            shape::<Uint8Vector8>(),
            Incompatible,
        ),
        (
            "byte_vector_and_a_uint16_vector",
            shape::<Bytes4>(),
            shape::<Uint16Vector4>(),
            Incompatible,
        ),
        (
            "uint8_vector_and_a_boolean_vector",
            shape::<Uint8Vector4>(),
            shape::<BooleanVector4>(),
            Incompatible,
        ),
        (
            "byte_vector_and_a_bare_uint8",
            shape::<Bytes4>(),
            shape::<u8>(),
            Incompatible,
        ),
        (
            "byte_list_and_its_uint8_spelling",
            shape::<ByteList4>(),
            shape::<Uint8List4>(),
            Compatible,
        ),
        (
            "two_spellings_of_one_byte_list",
            shape::<ByteList4>(),
            shape::<ByteList4Alias>(),
            Compatible,
        ),
        (
            "byte_lists_of_two_capacities",
            shape::<ByteList4>(),
            shape::<ByteList8>(),
            Incompatible,
        ),
        (
            "byte_list_and_a_wider_uint8_list",
            shape::<ByteList4>(),
            shape::<Uint8List8>(),
            Incompatible,
        ),
        (
            "byte_list_and_a_uint16_list",
            shape::<ByteList4>(),
            shape::<Uint16List4>(),
            Incompatible,
        ),
        (
            "uint8_list_and_a_boolean_list",
            shape::<Uint8List4>(),
            shape::<BooleanList4>(),
            Incompatible,
        ),
        (
            "byte_list_and_a_bare_uint8",
            shape::<ByteList4>(),
            shape::<u8>(),
            Incompatible,
        ),
        (
            "chunk_and_root",
            shape::<Chunk>(),
            shape::<Root>(),
            Compatible,
        ),
        (
            "opaque_byte_vector_and_uint8_vector",
            shape::<OpaqueByteVector4>(),
            shape::<Uint8Vector4>(),
            Compatible,
        ),
        (
            "opaque_byte_vector_and_a_byte_array",
            shape::<OpaqueByteVector4>(),
            shape::<Bytes4>(),
            Compatible,
        ),
        (
            "opaque_byte_list_and_uint8_list",
            shape::<OpaqueByteList4>(),
            shape::<Uint8List4>(),
            Compatible,
        ),
        (
            "unbounded_opaque_byte_list_and_its_uint8_spelling",
            shape::<OpaqueByteProgressiveList>(),
            shape::<Uint8ProgressiveList>(),
            Compatible,
        ),
    ]);
}

#[test]
fn bitfields_answer_for_their_capacity() {
    // The three bitfield shapes merkleize differently, so none of them crosses to another.
    assert_cases(&[
        (
            "two_spellings_of_one_bitvector",
            shape::<BitVector4>(),
            shape::<BitVector4Alias>(),
            Compatible,
        ),
        (
            "bitvectors_of_two_capacities",
            shape::<BitVector4>(),
            shape::<BitVector8>(),
            Incompatible,
        ),
        (
            "bitvector_and_bitlist_of_one_size",
            shape::<BitVector4>(),
            shape::<BitList4>(),
            Incompatible,
        ),
        (
            "bitvector_and_a_uint16_vector",
            shape::<BitVector4>(),
            shape::<Uint16Vector4>(),
            Incompatible,
        ),
        (
            "two_spellings_of_one_bitlist",
            shape::<BitList4>(),
            shape::<BitList4Alias>(),
            Compatible,
        ),
        (
            "bitlists_of_two_capacities",
            shape::<BitList4>(),
            shape::<BitList8>(),
            Incompatible,
        ),
        (
            "bitlist_and_progressive_bitlist",
            shape::<BitList4>(),
            shape::<ProgressiveBitList>(),
            Incompatible,
        ),
        (
            "bitlist_and_a_uint16_list",
            shape::<BitList4>(),
            shape::<Uint16List4>(),
            Incompatible,
        ),
        (
            "two_spellings_of_one_progressive_bitlist",
            shape::<ProgressiveBitList>(),
            shape::<Flags>(),
            Compatible,
        ),
        (
            "progressive_bitlist_and_a_list",
            shape::<ProgressiveBitList>(),
            shape::<Uint16List4>(),
            Incompatible,
        ),
    ]);
}

#[test]
fn sequences_answer_for_their_capacity_and_element_type() {
    // A vector needs one length, a list one capacity, and both need compatible elements.
    assert_cases(&[
        (
            "two_spellings_of_one_vector",
            shape::<Uint16Vector4>(),
            shape::<Uint16Vector4Alias>(),
            Compatible,
        ),
        (
            "vectors_of_two_lengths",
            shape::<Uint16Vector4>(),
            shape::<Uint16Vector8>(),
            Incompatible,
        ),
        (
            "vectors_over_two_element_widths",
            shape::<Uint16Vector4>(),
            shape::<Uint32Vector4>(),
            Incompatible,
        ),
        (
            "vector_and_list_of_one_size",
            shape::<Uint16Vector4>(),
            shape::<Uint16List4>(),
            Incompatible,
        ),
        (
            "vectors_over_compatible_shapes",
            shape::<SquareVector4>(),
            shape::<CircleVector4>(),
            Compatible,
        ),
        (
            "vectors_over_clashing_shapes",
            shape::<SquareVector4>(),
            shape::<WideColorVector4>(),
            Incompatible,
        ),
        (
            "two_spellings_of_one_list",
            shape::<Uint16List4>(),
            shape::<Uint16List4Alias>(),
            Compatible,
        ),
        (
            "lists_of_two_capacities",
            shape::<Uint16List4>(),
            shape::<Uint16List8>(),
            Incompatible,
        ),
        (
            "lists_over_two_element_widths",
            shape::<Uint16List4>(),
            shape::<Uint32List4>(),
            Incompatible,
        ),
        (
            "lists_over_compatible_shapes",
            shape::<SquareList4>(),
            shape::<CircleList4>(),
            Compatible,
        ),
        (
            "lists_over_clashing_shapes",
            shape::<SquareList4>(),
            shape::<WideColorList4>(),
            Incompatible,
        ),
        (
            "lists_of_shapes_at_two_capacities",
            shape::<SquareList4>(),
            shape::<SquareList8>(),
            Incompatible,
        ),
        (
            "two_spellings_of_one_progressive_list",
            shape::<Uint16ProgressiveList>(),
            shape::<Uint16ProgressiveListAlias>(),
            Compatible,
        ),
        (
            "progressive_lists_over_two_element_widths",
            shape::<Uint16ProgressiveList>(),
            shape::<Uint32ProgressiveList>(),
            Incompatible,
        ),
        (
            "a_progressive_list_and_a_bounded_one",
            shape::<Uint16ProgressiveList>(),
            shape::<Uint16ProgressiveList3>(),
            Compatible,
        ),
        (
            "progressive_lists_under_two_bounds",
            shape::<Uint16ProgressiveList3>(),
            shape::<Uint16ProgressiveList8>(),
            Compatible,
        ),
        (
            "a_bounded_progressive_list_and_a_bounded_list",
            shape::<Uint16ProgressiveList3>(),
            shape::<Uint16List4>(),
            Incompatible,
        ),
        (
            "a_progressive_bitlist_and_a_bounded_one",
            shape::<ProgressiveBitList>(),
            shape::<BoundedFlags>(),
            Compatible,
        ),
        (
            "progressive_lists_over_compatible_shapes",
            shape::<SquareProgressiveList>(),
            shape::<CircleProgressiveList>(),
            Compatible,
        ),
        (
            "progressive_lists_over_clashing_shapes",
            shape::<SquareProgressiveList>(),
            shape::<WideColorProgressiveList>(),
            Incompatible,
        ),
        (
            "progressive_and_bounded_list",
            shape::<Uint16ProgressiveList>(),
            shape::<Uint16List4>(),
            Incompatible,
        ),
        (
            "byte_list_and_progressive_list",
            shape::<Uint8List4>(),
            shape::<Uint8ProgressiveList>(),
            Incompatible,
        ),
        (
            "progressive_list_and_a_shape",
            shape::<Uint16ProgressiveList>(),
            shape::<Square>(),
            Incompatible,
        ),
    ]);
}

#[test]
fn containers_answer_for_their_fields_in_order() {
    // Field names, their order, and their types all have to line up.
    assert_cases(&[
        (
            "two_spellings_of_one_container",
            shape::<Pair>(),
            shape::<PairAlias>(),
            Compatible,
        ),
        (
            "containers_differing_by_a_field_name",
            shape::<Pair>(),
            shape::<PairRenamed>(),
            Incompatible,
        ),
        (
            "containers_with_the_fields_reordered",
            shape::<Pair>(),
            shape::<PairReordered>(),
            Incompatible,
        ),
        (
            "containers_differing_by_a_field_width",
            shape::<Pair>(),
            shape::<PairWidened>(),
            Incompatible,
        ),
        (
            "container_and_a_longer_one",
            shape::<Pair>(),
            shape::<PairExtended>(),
            Incompatible,
        ),
        (
            "container_and_progressive_container",
            shape::<Pair>(),
            shape::<Square>(),
            Incompatible,
        ),
        (
            "container_and_a_union",
            shape::<Pair>(),
            shape::<Shape>(),
            Incompatible,
        ),
    ]);
}

#[test]
fn progressive_containers_answer_for_their_positions() {
    // Layouts agree when every position set in both holds one name, of compatible types.
    assert_cases(&[
        (
            "two_spellings_of_one_layout",
            shape::<Square>(),
            shape::<SquareRestated>(),
            Compatible,
        ),
        (
            "square_and_circle",
            shape::<Square>(),
            shape::<Circle>(),
            Compatible,
        ),
        (
            "layouts_that_do_not_overlap",
            shape::<Square>(),
            shape::<Tail>(),
            Compatible,
        ),
        (
            "shared_position_holding_two_widths",
            shape::<Square>(),
            shape::<WideColor>(),
            Incompatible,
        ),
        (
            "shared_position_holding_two_widths_again",
            shape::<Circle>(),
            shape::<WideColor>(),
            Incompatible,
        ),
        (
            "shared_position_holding_two_names",
            shape::<Square>(),
            shape::<Shade>(),
            Incompatible,
        ),
        (
            "one_name_at_two_positions",
            shape::<Square>(),
            shape::<MovedSide>(),
            Incompatible,
        ),
        (
            "progressive_container_and_a_union",
            shape::<Square>(),
            shape::<Shape>(),
            Incompatible,
        ),
    ]);
}

#[test]
fn unions_answer_for_every_pair_of_their_options() {
    // Selectors play no part.
    // Two unions agree when every option of one fits every option of the other.
    assert_cases(&[
        (
            "unions_over_the_same_two_shapes",
            shape::<Shape>(),
            shape::<ShapeRestated>(),
            Compatible,
        ),
        (
            "two_options_and_one_that_fits_both",
            shape::<Shape>(),
            shape::<SquareOnly>(),
            Compatible,
        ),
        (
            "unions_over_unrelated_options",
            shape::<Shape>(),
            shape::<NumberUnion>(),
            Incompatible,
        ),
        (
            "two_unions_of_unions",
            shape::<NestedShape>(),
            shape::<NestedShapeAlias>(),
            Compatible,
        ),
        (
            "union_and_a_basic_type",
            shape::<Shape>(),
            shape::<u8>(),
            Incompatible,
        ),
    ]);
}

#[test]
fn a_container_field_recurses_into_the_relation() {
    // The tag lines up in all three holders, so the shape field carries the decision.
    assert_relation(shape::<SquareHolder>(), shape::<CircleHolder>(), Compatible);
    assert_relation(
        shape::<SquareHolder>(),
        shape::<WideColorHolder>(),
        Incompatible,
    );
    assert_relation(
        shape::<CircleHolder>(),
        shape::<WideColorHolder>(),
        Incompatible,
    );
}

#[test]
fn a_container_field_that_is_a_union_recurses_too() {
    // The union in the body field is compared by the union rule, one level down.
    assert_relation(
        shape::<UnionHolder>(),
        shape::<RestatedUnionHolder>(),
        Compatible,
    );
    assert_relation(
        shape::<UnionHolder>(),
        shape::<NumberUnionHolder>(),
        Incompatible,
    );
}

#[test]
fn a_union_of_unions_recurses_through_both_levels() {
    // The four crossing pairs reduce to Square against Circle, or Square against Square.
    assert_relation(
        shape::<NestedShape>(),
        shape::<NestedShapeAlias>(),
        Compatible,
    );

    // Comparing a union of unions with the union one level down pits Shape against Square.
    // A union never fits a progressive container.
    assert_relation(shape::<NestedShape>(), shape::<Shape>(), Incompatible);
}

#[test]
fn a_list_of_compatible_things_is_compatible() {
    // The element rule is the relation itself, so a sequence inherits what its elements do.
    assert_relation(shape::<SquareList4>(), shape::<CircleList4>(), Compatible);
    assert_relation(
        shape::<SquareProgressiveList>(),
        shape::<CircleProgressiveList>(),
        Compatible,
    );
    assert_relation(
        shape::<SquareVector4>(),
        shape::<CircleVector4>(),
        Compatible,
    );

    // The capacity still has to match, however compatible the elements are.
    assert_relation(shape::<SquareList4>(), shape::<SquareList8>(), Incompatible);
}

#[test]
fn recursion_reaches_through_two_levels_of_element_type() {
    // Progressive lists whose elements are bounded lists of shapes defer down to the shapes.
    assert_relation(
        shape::<ProgressiveList<SquareList4>>(),
        shape::<ProgressiveList<CircleList4>>(),
        Compatible,
    );
    assert_relation(
        shape::<ProgressiveList<SquareList4>>(),
        shape::<ProgressiveList<WideColorList4>>(),
        Incompatible,
    );
}

#[test]
fn progressive_layouts_may_share_no_position_at_all() {
    // Square sets positions 0 and 2, Tail sets position 3, and Shade sets position 0.
    assert_relation(shape::<Square>(), shape::<Tail>(), Compatible);
    assert_relation(shape::<Shade>(), shape::<Tail>(), Compatible);

    // Shade and Square both set position 0, under two names.
    assert_relation(shape::<Shade>(), shape::<Square>(), Incompatible);

    // Not in the reference: two names at one position clash even when their types agree.
    // WideShade puts a `uint16` at position 0, as Square does, under another name.
    assert_relation(shape::<WideShade>(), shape::<Square>(), Incompatible);
}

#[test]
fn progressive_layouts_pin_a_shared_name_to_one_position() {
    // Square puts side at position 0, MovedSide at position 1, and both put color at position 2.
    // Every position set in both agrees, so only the name rule refuses the pair.
    assert_relation(shape::<Square>(), shape::<MovedSide>(), Incompatible);

    // The shared position 2 is fine on its own, which is what makes the case sharp.
    let (
        ShapeKind::ProgressiveContainer {
            fields: square_fields,
            ..
        },
        ShapeKind::ProgressiveContainer {
            fields: moved_fields,
            ..
        },
    ) = (shape::<Square>().kind(), shape::<MovedSide>().kind())
    else {
        panic!("a progressive container derives a progressive container shape");
    };
    assert_eq!(
        (square_fields[1].name(), moved_fields[1].name()),
        ("color", "color")
    );
    assert_relation(
        square_fields[1].shape(),
        moved_fields[1].shape(),
        Compatible,
    );
}

#[test]
fn a_type_declaring_no_shape_is_compatible_with_nothing() {
    // The reference answers false for an undeclared shape, and this crate answers unknown.
    // Either answer refuses the union.
    assert_cases(&[
        (
            "byte_array_bases",
            shape::<Undeclared>(),
            shape::<Named<Undeclared, 14>>(),
            Unknown,
        ),
        (
            "vector_base_with_a_vector",
            shape::<Undeclared>(),
            shape::<Uint16Vector4>(),
            Unknown,
        ),
        (
            "list_base_with_a_list",
            shape::<Undeclared>(),
            shape::<Uint16List4>(),
            Unknown,
        ),
        (
            "progressive_list_base",
            shape::<Undeclared>(),
            shape::<Uint16ProgressiveList>(),
            Unknown,
        ),
        (
            "progressive_container_base",
            shape::<Undeclared>(),
            shape::<Square>(),
            Unknown,
        ),
        (
            "union_base",
            shape::<Undeclared>(),
            shape::<Shape>(),
            Unknown,
        ),
    ]);
}

#[test]
fn unions_are_compared_across_every_crossing_pair_of_options() {
    // The pair crossing at Tail agrees, so stopping at one pair would answer compatible.
    assert_relation(shape::<Tail>(), shape::<Tail>(), Compatible);

    // The pair crossing at Square and Shade does not, and that is the answer.
    assert_relation(shape::<Square>(), shape::<Shade>(), Incompatible);
    assert_relation(
        shape::<SquareOrTail>(),
        shape::<ShadeOrTail>(),
        Incompatible,
    );
}

#[test]
fn an_undeclared_part_is_unknown_unless_another_part_is_incompatible() {
    // Invariant: three-valued conjunction, where an incompatible part outranks an unknown one.
    //
    // Fixture state: two containers whose first field is undeclared in both.
    #[derive(TreeHash)]
    struct UndeclaredThenNarrow {
        first: Undeclared,
        second: u8,
    }
    #[derive(TreeHash)]
    struct UndeclaredThenNarrowAgain {
        first: Undeclared,
        second: u8,
    }
    #[derive(TreeHash)]
    struct UndeclaredThenWide {
        first: Undeclared,
        second: u16,
    }

    // The second fields agree, so the answer rests on the undeclared first field.
    assert_relation(
        shape::<UndeclaredThenNarrow>(),
        shape::<UndeclaredThenNarrowAgain>(),
        Unknown,
    );

    // The second fields clash, which decides whatever the first field is.
    assert_relation(
        shape::<UndeclaredThenNarrow>(),
        shape::<UndeclaredThenWide>(),
        Incompatible,
    );

    // A shared undeclared type is still unknown: only the derive can see that the types are equal.
    assert_relation(shape::<Undeclared>(), shape::<Undeclared>(), Unknown);

    // An undeclared option leaves two unions unknown, until another pair of options clashes.
    //
    // Fixture state: a union of an undeclared option and a boolean, against one-option unions.
    assert_relation(shape::<UndeclaredOnly>(), shape::<Shape>(), Unknown);
    const UNDECLARED_OR_BOOLEAN: &MerkleShape = &MerkleShape::compatible_union(&[
        UnionOptionShape::new(1, &MerkleShape::opaque()),
        UnionOptionShape::new(2, &MerkleShape::boolean()),
    ]);
    const BOOLEAN_ONLY: &MerkleShape =
        &MerkleShape::compatible_union(&[UnionOptionShape::new(1, &MerkleShape::boolean())]);
    const UINT8_ONLY: &MerkleShape =
        &MerkleShape::compatible_union(&[UnionOptionShape::new(1, &MerkleShape::uint(8))]);
    // The boolean pair agrees, so the undeclared pair decides: unknown.
    assert_relation(UNDECLARED_OR_BOOLEAN, BOOLEAN_ONLY, Unknown);
    // The boolean against `uint8` clashes, which decides whatever the undeclared option is.
    assert_relation(UNDECLARED_OR_BOOLEAN, UINT8_ONLY, Incompatible);
}

#[test]
fn the_relation_evaluates_at_compile_time() {
    // The derive relies on constant evaluation, so the relation must answer inside a constant.
    const NARROW_AGAINST_WIDE: Compatibility = u8::MERKLE_SHAPE.compatibility(u16::MERKLE_SHAPE);
    const SQUARE_AGAINST_CIRCLE: Compatibility =
        Square::MERKLE_SHAPE.compatibility(Circle::MERKLE_SHAPE);
    assert_eq!(NARROW_AGAINST_WIDE, Incompatible);
    assert_eq!(SQUARE_AGAINST_CIRCLE, Compatible);
}

#[test]
fn a_name_and_its_prefix_are_two_names() {
    // Fixture state: one-field containers named `a` and `ab`, of one type.
    const SHORT: &MerkleShape =
        &MerkleShape::container(&[FieldShape::new("a", &MerkleShape::uint(8))]);
    const LONG: &MerkleShape =
        &MerkleShape::container(&[FieldShape::new("ab", &MerkleShape::uint(8))]);

    // A comparison that stops at the shorter name would call them one name.
    assert_relation(SHORT, LONG, Incompatible);
}

#[test]
fn a_name_moved_past_the_end_of_the_shorter_layout() {
    // Invariant: a name set in both layouts sits at one position, even past the shorter layout.
    const UINT8: MerkleShape = MerkleShape::uint(8);
    const A_AT_1: MerkleShape =
        MerkleShape::progressive_container(&[false, true], &[FieldShape::new("a", &UINT8)]);
    const A_AT_0: MerkleShape =
        MerkleShape::progressive_container(&[true], &[FieldShape::new("a", &UINT8)]);
    const A_AT_2: MerkleShape =
        MerkleShape::progressive_container(&[false, false, true], &[FieldShape::new("a", &UINT8)]);

    // Fixture state: `a` at position 1 against `a` at position 0, in both orders.
    assert_relation(&A_AT_1, &A_AT_0, Incompatible);

    // Fixture state: `a` at position 0 against `a` at position 2, two past the shorter layout.
    assert_relation(&A_AT_0, &A_AT_2, Incompatible);
}

#[test]
fn a_container_and_a_progressive_container_are_two_kinds() {
    // Invariant: the kind decides first; one field `a: uint8` on each side changes nothing.
    const UINT8: MerkleShape = MerkleShape::uint(8);
    const PLAIN: MerkleShape = MerkleShape::container(&[FieldShape::new("a", &UINT8)]);
    const PROGRESSIVE: MerkleShape =
        MerkleShape::progressive_container(&[true], &[FieldShape::new("a", &UINT8)]);

    // A container merkleizes into a tree sized by its fields, a progressive one does not.
    assert_relation(&PLAIN, &PROGRESSIVE, Incompatible);
}
