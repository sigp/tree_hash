//! Merkle tree shapes of SSZ types, and their compatibility.
//!
//! Follows [EIP-8016, Compatible Merkleization][compat].
//!
//! [compat]: https://github.com/ethereum/EIPs/blob/f2a1996987ca6753f026f7265dfac9c036bcfa58/EIPS/eip-8016.md#compatible-merkleization

/// The widths of `uintN` that SSZ defines, in bits.
const UINT_BITS: [u16; 6] = [8, 16, 32, 64, 128, 256];

/// The most entries of a progressive layout, so that it packs into one chunk.
///
/// Source: EIP-7495, `ProgressiveContainer(active_fields)`.
const MAX_ACTIVE_FIELDS: usize = 256;

/// The lowest union selector: zero is reserved, per EIP-8016.
const MIN_SELECTOR: u8 = 1;

/// The highest union selector: the high bit is reserved, per EIP-8016.
const MAX_SELECTOR: u8 = 127;

/// The most options of a union: one per selector from 1 to 127.
// The cast widens `u8` to `usize`, so it cannot truncate.
const MAX_OPTIONS: usize = MAX_SELECTOR as usize;

/// The Merkleization of an SSZ type, as far as it decides compatibility.
///
/// The shape of a type refers to the shapes of the types it holds.
///
/// A shape is built only by its constructors, and is read through its kind.
/// Its fields are private, so no code changes a shape once a constructor has checked it.
///
/// The constructors refuse the illegal types that a shape spells on its own.
/// A union of options with incompatible Merkleization is not refused here: the derive refuses it, pair by pair.
///
/// A byte array has no kind of its own.
/// SSZ aliases `ByteVector[N]` to `Vector[byte, N]` and `ByteList[N]` to `List[byte, N]` ([Aliases]).
/// EIP-8016 makes `byte` compatible with `uint8`, in both directions.
/// So a byte array is a vector or a list of `uint8`, and a `byte` is a `uint8`.
///
/// [Aliases]: https://github.com/ethereum/consensus-specs/blob/ad36024441cf910d428d03f87f331fbbd2b3e5f1/ssz/simple-serialize.md#aliases
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MerkleShape {
    /// The kind of type, with the parameters its Merkleization depends on.
    kind: ShapeKind,
}

/// The kind of an SSZ type and its parameters, as a shape reads them.
///
/// A copy of a kind is only a view: no constructor builds a shape from one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ShapeKind {
    /// An unsigned integer `uintN`.
    Uint {
        /// The width `N`, in bits.
        bits: u16,
    },
    /// A `boolean`.
    Boolean,
    /// A `Bitvector[N]`.
    Bitvector {
        /// The number of bits `N`.
        length: usize,
    },
    /// A `Bitlist[N]`.
    Bitlist {
        /// The capacity `N`, in bits.
        limit: usize,
    },
    /// A `ProgressiveBitlist`, from EIP-7916.
    ProgressiveBitlist,
    /// A `Vector[type, N]`.
    Vector {
        /// The shape of `type`.
        element: &'static MerkleShape,
        /// The number of elements `N`.
        length: usize,
    },
    /// A `List[type, N]`.
    List {
        /// The shape of `type`.
        element: &'static MerkleShape,
        /// The capacity `N`, in elements.
        limit: usize,
    },
    /// A `ProgressiveList[type]`, from EIP-7916.
    ProgressiveList {
        /// The shape of `type`.
        element: &'static MerkleShape,
    },
    /// A `Container`.
    Container {
        /// The fields in declaration order.
        fields: &'static [FieldShape],
    },
    /// A `ProgressiveContainer(active_fields)`, from EIP-7495.
    ///
    /// The fields fill the `1` entries of the layout in order, one field per entry.
    ProgressiveContainer {
        /// The layout `active_fields`: entry `i` is set when position `i` holds a field.
        active_fields: &'static [bool],
        /// The fields in declaration order.
        fields: &'static [FieldShape],
    },
    /// A `CompatibleUnion({selector: type})`, from EIP-8016.
    CompatibleUnion {
        /// The options in declaration order.
        options: &'static [UnionOptionShape],
    },
    /// A type whose shape is not declared.
    ///
    /// Compatibility involving it is unknown, never assumed.
    Opaque,
}

/// A named field of a container or a progressive container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FieldShape {
    /// The field name, as SSZ declares it.
    name: &'static str,
    /// The shape of the field type.
    shape: &'static MerkleShape,
    /// The FNV-1a hash of the name, so that most unequal names differ at the first comparison.
    name_hash: u64,
}

/// An option of a compatible union.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnionOptionShape {
    /// The selector that the root mixes in for this option.
    selector: u8,
    /// The shape of the option type.
    shape: &'static MerkleShape,
}

/// Whether two shapes have compatible Merkleization, in three-valued logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub enum Compatibility {
    /// The two shapes are compatible under every rule of EIP-8016.
    Compatible,
    /// Some rule of EIP-8016 fails, whatever the undeclared shapes are.
    Incompatible,
    /// The answer depends on a shape that is not declared.
    Unknown,
}

impl Compatibility {
    /// Conjunction: one incompatible part decides, then one unknown part.
    const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Incompatible, _) | (_, Self::Incompatible) => Self::Incompatible,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Compatible, Self::Compatible) => Self::Compatible,
        }
    }

    /// Compatible when the condition holds, incompatible otherwise.
    const fn when(condition: bool) -> Self {
        if condition {
            Self::Compatible
        } else {
            Self::Incompatible
        }
    }
}

impl FieldShape {
    /// A field of this name and shape.
    #[must_use]
    pub const fn new(name: &'static str, shape: &'static MerkleShape) -> Self {
        Self {
            name,
            shape,
            name_hash: fnv1a(name.as_bytes()),
        }
    }

    /// The field name, as SSZ declares it.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The shape of the field type.
    #[must_use]
    pub const fn shape(&self) -> &'static MerkleShape {
        self.shape
    }
}

impl UnionOptionShape {
    /// An option of this selector and shape; the union checks the selector.
    #[must_use]
    pub const fn new(selector: u8, shape: &'static MerkleShape) -> Self {
        Self { selector, shape }
    }

    /// The selector that the root mixes in for this option.
    #[must_use]
    pub const fn selector(&self) -> u8 {
        self.selector
    }

    /// The shape of the option type.
    #[must_use]
    pub const fn shape(&self) -> &'static MerkleShape {
        self.shape
    }
}

// Every constructor refuses the illegal types of SSZ, EIP-7495 and EIP-8016 that its shape spells on its own.
//
// Sources:
//
// - SSZ, illegal types: https://github.com/ethereum/consensus-specs/blob/ad36024441cf910d428d03f87f331fbbd2b3e5f1/ssz/simple-serialize.md#illegal-types
// - EIP-7495: https://github.com/ethereum/EIPs/blob/875fcf6d084c096195fec170310514444f537133/EIPS/eip-7495.md
// - EIP-8016: https://github.com/ethereum/EIPs/blob/f2a1996987ca6753f026f7265dfac9c036bcfa58/EIPS/eip-8016.md
impl MerkleShape {
    /// The kind of type and its parameters, as a copy.
    #[must_use]
    pub const fn kind(&self) -> ShapeKind {
        self.kind
    }

    /// The shape of a type that does not declare one.
    #[must_use]
    pub const fn opaque() -> Self {
        Self {
            kind: ShapeKind::Opaque,
        }
    }

    /// The shape of `uintN`, for a width `N` in bits.
    ///
    /// # Panics
    ///
    /// Panics, at compile time in a constant, if SSZ defines no `uintN` of this width.
    #[must_use]
    pub const fn uint(bits: u16) -> Self {
        let mut index = 0;
        while index < UINT_BITS.len() {
            if UINT_BITS[index] == bits {
                return Self {
                    kind: ShapeKind::Uint { bits },
                };
            }
            index += 1;
        }
        panic!("illegal uintN: SSZ defines N in 8, 16, 32, 64, 128 and 256 only")
    }

    /// The shape of `boolean`.
    #[must_use]
    pub const fn boolean() -> Self {
        Self {
            kind: ShapeKind::Boolean,
        }
    }

    /// The shape of `Bitvector[N]`.
    ///
    /// # Panics
    ///
    /// Panics, at compile time in a constant, if `N` is zero: SSZ makes `Bitvector[0]` illegal.
    #[must_use]
    pub const fn bitvector(length: usize) -> Self {
        assert!(
            length > 0,
            "illegal Bitvector[0]: SSZ forbids an empty vector type"
        );
        Self {
            kind: ShapeKind::Bitvector { length },
        }
    }

    /// The shape of `Bitlist[N]`.
    #[must_use]
    pub const fn bitlist(limit: usize) -> Self {
        Self {
            kind: ShapeKind::Bitlist { limit },
        }
    }

    /// The shape of `ProgressiveBitlist`.
    #[must_use]
    pub const fn progressive_bitlist() -> Self {
        Self {
            kind: ShapeKind::ProgressiveBitlist,
        }
    }

    /// The shape of `Vector[type, N]`.
    ///
    /// # Panics
    ///
    /// Panics, at compile time in a constant, if `N` is zero: SSZ makes `Vector[type, 0]` illegal.
    #[must_use]
    pub const fn vector(element: &'static MerkleShape, length: usize) -> Self {
        assert!(
            length > 0,
            "illegal Vector[type, 0]: SSZ forbids an empty vector type"
        );
        Self {
            kind: ShapeKind::Vector { element, length },
        }
    }

    /// The shape of `List[type, N]`.
    #[must_use]
    pub const fn list(element: &'static MerkleShape, limit: usize) -> Self {
        Self {
            kind: ShapeKind::List { element, limit },
        }
    }

    /// The shape of `ProgressiveList[type]`.
    #[must_use]
    pub const fn progressive_list(element: &'static MerkleShape) -> Self {
        Self {
            kind: ShapeKind::ProgressiveList { element },
        }
    }

    /// The shape of a `Container` with these fields, in declaration order.
    ///
    /// # Panics
    ///
    /// Panics, at compile time in a constant, if there is no field, or two fields share a name.
    /// SSZ makes a container with no fields illegal.
    #[must_use]
    pub const fn container(fields: &'static [FieldShape]) -> Self {
        assert!(
            !fields.is_empty(),
            "illegal container: SSZ forbids a container with no fields"
        );
        assert!(
            names_are_distinct(fields),
            "illegal container: two fields share a name"
        );
        Self {
            kind: ShapeKind::Container { fields },
        }
    }

    /// The shape of a `ProgressiveContainer(active_fields)` with these fields, in declaration order.
    ///
    /// # Panics
    ///
    /// Panics, at compile time in a constant, if the layout is illegal:
    ///
    /// - EIP-7495 makes a layout illegal when it is empty, ends in `0`, or has more than 256 entries;
    /// - EIP-7495 also needs one field per set entry;
    /// - two fields may not share a name.
    #[must_use]
    pub const fn progressive_container(
        active_fields: &'static [bool],
        fields: &'static [FieldShape],
    ) -> Self {
        assert!(
            !active_fields.is_empty(),
            "illegal progressive container: EIP-7495 forbids an empty active_fields"
        );
        assert!(
            active_fields[active_fields.len() - 1],
            "illegal progressive container: EIP-7495 forbids an active_fields ending in 0"
        );
        assert!(
            active_fields.len() <= MAX_ACTIVE_FIELDS,
            "illegal progressive container: EIP-7495 forbids more than 256 active_fields entries"
        );
        let mut set = 0;
        let mut position = 0;
        while position < active_fields.len() {
            if active_fields[position] {
                set += 1;
            }
            position += 1;
        }
        assert!(
            set == fields.len(),
            "illegal progressive container: EIP-7495 needs one field per set active_fields entry"
        );
        assert!(
            names_are_distinct(fields),
            "illegal progressive container: two fields share a name"
        );
        Self {
            kind: ShapeKind::ProgressiveContainer {
                active_fields,
                fields,
            },
        }
    }

    /// The shape of `CompatibleUnion({selector: type})` with these options.
    ///
    /// # Panics
    ///
    /// Panics, at compile time in a constant, if EIP-8016 makes the union illegal by its options:
    /// there is none, more than 127, a selector lies outside 1 to 127, or two options share a selector.
    ///
    /// The compatibility of the options is not checked here: the derive checks it, and names the clashing pair.
    #[must_use]
    pub const fn compatible_union(options: &'static [UnionOptionShape]) -> Self {
        assert!(
            !options.is_empty(),
            "illegal compatible union: EIP-8016 forbids a union without options"
        );
        assert!(
            options.len() <= MAX_OPTIONS,
            "illegal compatible union: EIP-8016 allows at most 127 options, one per selector"
        );
        // One bit per selector, so that a repeat is found in one pass.
        let mut seen: u128 = 0;
        let mut index = 0;
        while index < options.len() {
            let selector = options[index].selector;
            assert!(
                MIN_SELECTOR <= selector && selector <= MAX_SELECTOR,
                "illegal compatible union: EIP-8016 forbids a selector outside 1 to 127"
            );
            assert!(
                seen & (1 << selector) == 0,
                "illegal compatible union: two options share a selector"
            );
            seen |= 1 << selector;
            index += 1;
        }
        Self {
            kind: ShapeKind::CompatibleUnion { options },
        }
    }

    /// Whether two shapes have compatible Merkleization, per EIP-8016.
    ///
    /// The relation is symmetric and not transitive.
    /// It is reflexive on every shape without an opaque part whose unions have pairwise compatible options.
    ///
    /// An opaque part answers unknown unless another part is already incompatible.
    ///
    /// The first rule of EIP-8016, that a type is compatible with itself, needs type identity.
    /// A constant cannot compare two types, so that rule is left to the caller.
    ///
    /// # Performance
    ///
    /// Time is linear in the size of the two shapes, with two exceptions:
    ///
    /// - a field set in only one of two progressive layouts is looked up among the fields of the other;
    /// - two unions compare every pair of their options.
    ///
    /// Names compare by hash first, then by length, then by bytes.
    ///
    /// In a constant, the compiler stops an evaluation that runs long with the deny-by-default `long_running_const_eval` lint.
    /// The derive checks each pair of options in its own constant, where it allows that lint.
    pub const fn compatibility(&self, other: &MerkleShape) -> Compatibility {
        match (self.kind, other.kind) {
            // An undeclared shape could be any shape.
            (ShapeKind::Opaque, _) | (_, ShapeKind::Opaque) => Compatibility::Unknown,
            // A basic type is compatible with itself only.
            //
            // EIP-8016: `byte` is compatible with `uint8`, which this crate writes as `uint8`.
            (ShapeKind::Uint { bits: left }, ShapeKind::Uint { bits: right }) => {
                Compatibility::when(left == right)
            }
            (ShapeKind::Boolean, ShapeKind::Boolean) => Compatibility::Compatible,
            // EIP-8016: `Bitvector[N]` are compatible if they share the same capacity `N`.
            (ShapeKind::Bitvector { length: left }, ShapeKind::Bitvector { length: right }) => {
                Compatibility::when(left == right)
            }
            // EIP-8016: `Bitlist[N]` are compatible if they share the same capacity `N`.
            (ShapeKind::Bitlist { limit: left }, ShapeKind::Bitlist { limit: right }) => {
                Compatibility::when(left == right)
            }
            // EIP-8016: types are compatible with themselves, and a progressive bitlist has one shape.
            (ShapeKind::ProgressiveBitlist, ShapeKind::ProgressiveBitlist) => {
                Compatibility::Compatible
            }
            // EIP-8016: `Vector[type, N]` are compatible if `type` is and `N` is shared.
            (
                ShapeKind::Vector {
                    element: left,
                    length: left_length,
                },
                ShapeKind::Vector {
                    element: right,
                    length: right_length,
                },
            ) => Compatibility::when(left_length == right_length).and(left.compatibility(right)),
            // EIP-8016: `List[type, N]` are compatible if `type` is and `N` is shared.
            (
                ShapeKind::List {
                    element: left,
                    limit: left_limit,
                },
                ShapeKind::List {
                    element: right,
                    limit: right_limit,
                },
            ) => Compatibility::when(left_limit == right_limit).and(left.compatibility(right)),
            // EIP-8016: `ProgressiveList[type]` are compatible if `type` is compatible.
            (
                ShapeKind::ProgressiveList { element: left },
                ShapeKind::ProgressiveList { element: right },
            ) => left.compatibility(right),
            // EIP-8016: `Container` are compatible if they share the same field names in the same order.
            //
            // All their field types are compatible as well.
            (ShapeKind::Container { fields: left }, ShapeKind::Container { fields: right }) => {
                fields_compatibility(left, right)
            }
            // EIP-8016: `ProgressiveContainer(active_fields)` are compatible by their layouts.
            (
                ShapeKind::ProgressiveContainer {
                    active_fields: left_active,
                    fields: left_fields,
                },
                ShapeKind::ProgressiveContainer {
                    active_fields: right_active,
                    fields: right_fields,
                },
            ) => layouts_compatibility(left_active, left_fields, right_active, right_fields),
            // EIP-8016: `CompatibleUnion` are compatible if all type options across both are.
            (
                ShapeKind::CompatibleUnion { options: left },
                ShapeKind::CompatibleUnion { options: right },
            ) => {
                let mut result = Compatibility::Compatible;
                let mut index = 0;
                while index < left.len() {
                    result = result.and(option_against_all(left[index].shape, right));
                    index += 1;
                }
                result
            }
            // EIP-8016: all other types are incompatible.
            _ => Compatibility::Incompatible,
        }
    }
}

/// One option of a union against every option of another.
///
/// Compatibility is not transitive, so one crossing pair says nothing about the rest.
const fn option_against_all(option: &MerkleShape, others: &[UnionOptionShape]) -> Compatibility {
    let mut result = Compatibility::Compatible;
    let mut index = 0;
    while index < others.len() {
        result = result.and(option.compatibility(others[index].shape));
        index += 1;
    }
    result
}

/// Two field lists pair one to one, by name in order, each pair compatible.
const fn fields_compatibility(left: &[FieldShape], right: &[FieldShape]) -> Compatibility {
    if left.len() != right.len() {
        return Compatibility::Incompatible;
    }
    let mut result = Compatibility::Compatible;
    let mut index = 0;
    while index < left.len() {
        // A field renamed at one index moves its generalized index.
        if !same_name(&left[index], &right[index]) {
            return Compatibility::Incompatible;
        }
        result = result.and(left[index].shape.compatibility(right[index].shape));
        index += 1;
    }
    result
}

/// Two progressive layouts place the fields they share alike.
///
/// Two rules bind the pair:
///
/// - a position set in both holds one name, of compatible types;
/// - a name set in both sits at one position.
///
/// The second rule does not follow from the first, since one name can sit at two positions.
///
/// ```text
/// position     0      1      2
/// (1, 0, 1)    side   -      color
/// (0, 1, 1)    -      side   color
/// ```
///
/// A position set in only one layout is free: the other leaves a zero leaf there.
///
/// The two layouts are walked together, position by position.
///
/// Only a name at a position set in the left layout alone is looked up in the right one.
/// That is enough when names are distinct within each layout, which every constructor ensures.
/// Take a name at left position `p` and right position `q`, with `p != q`:
///
/// - if the right layout leaves `p` unset, the lookup at `p` finds the name;
/// - if it sets `p`, it holds another name there, since its copy of the name sits at `q`, and the first rule fails.
const fn layouts_compatibility(
    left_active: &[bool],
    left_fields: &[FieldShape],
    right_active: &[bool],
    right_fields: &[FieldShape],
) -> Compatibility {
    let mut result = Compatibility::Compatible;
    let mut position = 0;
    // Invariant: the ordinals count the set entries before the position, so they index the fields.
    let mut left_ordinal = 0;
    let mut right_ordinal = 0;
    while position < left_active.len() || position < right_active.len() {
        let left_set = position < left_active.len() && left_active[position];
        let right_set = position < right_active.len() && right_active[position];
        if left_set && right_set {
            let left = &left_fields[left_ordinal];
            let right = &right_fields[right_ordinal];
            // A proof addresses a position, so two names there would read as each other.
            if !same_name(left, right) {
                return Compatibility::Incompatible;
            }
            result = result.and(left.shape.compatibility(right.shape));
        } else if left_set && has_name(right_fields, &left_fields[left_ordinal]) {
            // EIP-8016: no other field name is shared across both types.
            return Compatibility::Incompatible;
        }
        if left_set {
            left_ordinal += 1;
        }
        if right_set {
            right_ordinal += 1;
        }
        position += 1;
    }
    result
}

/// Whether no two fields share a name.
///
/// Every pair is compared, by hash first, so that a long shared prefix costs one comparison of words.
const fn names_are_distinct(fields: &[FieldShape]) -> bool {
    let mut index = 0;
    while index < fields.len() {
        let mut other = index + 1;
        while other < fields.len() {
            if same_name(&fields[index], &fields[other]) {
                return false;
            }
            other += 1;
        }
        index += 1;
    }
    true
}

/// Whether some field has the name of this one.
const fn has_name(fields: &[FieldShape], field: &FieldShape) -> bool {
    let mut index = 0;
    while index < fields.len() {
        if same_name(&fields[index], field) {
            return true;
        }
        index += 1;
    }
    false
}

/// Whether two fields have one name: hash, then length, then bytes.
const fn same_name(left: &FieldShape, right: &FieldShape) -> bool {
    left.name_hash == right.name_hash && str_eq(left.name, right.name)
}

/// Byte equality of two strings, usable in constant evaluation.
const fn str_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// The 64-bit FNV-1a hash of some bytes.
///
/// Source: the FNV specification, draft-eastlake-fnv, section 2.
const fn fnv1a(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    let mut index = 0;
    while index < bytes.len() {
        hash ^= bytes[index] as u64;
        hash = hash.wrapping_mul(PRIME);
        index += 1;
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_matches_the_published_vectors() {
        // Oracle: the 64-bit FNV-1a test vectors of draft-eastlake-fnv, section 8.
        assert_eq!(fnv1a(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn names_are_distinct_finds_a_repeat() {
        // Fixture state: three fields, the last repeating the first; `ab` shares a prefix with `a`.
        const BOOLEAN: MerkleShape = MerkleShape::boolean();
        let shape = &BOOLEAN;
        let fields = [
            FieldShape::new("a", shape),
            FieldShape::new("ab", shape),
            FieldShape::new("a", shape),
        ];
        assert!(names_are_distinct(&fields[..2]));
        assert!(!names_are_distinct(&fields));
    }

    #[test]
    fn every_pair_is_symmetric_and_lifts_to_one_option_unions() {
        // Fixture state: one shape of every kind, and a second of some kinds with other parameters.
        let leak = |shape: MerkleShape| -> &'static MerkleShape { Box::leak(Box::new(shape)) };
        let uint8 = leak(MerkleShape::uint(8));
        let fields = |name: &'static str| -> &'static [FieldShape] {
            Box::leak(Box::new([FieldShape::new(name, uint8)]))
        };
        let shapes = [
            uint8,
            leak(MerkleShape::uint(16)),
            leak(MerkleShape::boolean()),
            leak(MerkleShape::bitvector(4)),
            leak(MerkleShape::bitlist(4)),
            leak(MerkleShape::progressive_bitlist()),
            leak(MerkleShape::vector(uint8, 4)),
            leak(MerkleShape::list(uint8, 4)),
            leak(MerkleShape::list(uint8, 8)),
            leak(MerkleShape::progressive_list(uint8)),
            leak(MerkleShape::container(fields("a"))),
            leak(MerkleShape::container(fields("b"))),
            leak(MerkleShape::progressive_container(&[true], fields("a"))),
            leak(MerkleShape::opaque()),
        ];

        for left in shapes {
            for right in shapes {
                // The relation does not depend on the order of its operands.
                assert_eq!(left.compatibility(right), right.compatibility(left));

                // EIP-8016: two unions agree when all their options do, so one option each lifts the answer.
                let left_union = leak(MerkleShape::compatible_union(Box::leak(Box::new([
                    UnionOptionShape::new(1, left),
                ]))));
                let right_union = leak(MerkleShape::compatible_union(Box::leak(Box::new([
                    UnionOptionShape::new(2, right),
                ]))));
                assert_eq!(
                    left_union.compatibility(right_union),
                    left.compatibility(right)
                );

                // A union is never a non-union type, unless that type is undeclared.
                let expected = if matches!(right.kind(), ShapeKind::Opaque) {
                    Compatibility::Unknown
                } else {
                    Compatibility::Incompatible
                };
                assert_eq!(left_union.compatibility(right), expected);
            }
        }
    }
}
