use super::*;
use alloy_primitives::{Address, FixedBytes, U128, U256};
use ssz::{Bitfield, Fixed, Progressive, Variable};
use std::rc::Rc;
use std::sync::Arc;
use typenum::Unsigned;

fn int_to_hash256(int: u64) -> Hash256 {
    let mut bytes = [0; HASHSIZE];
    bytes[0..8].copy_from_slice(&int.to_le_bytes());
    Hash256::from_slice(&bytes)
}

macro_rules! impl_for_bitsize {
    ($type: ident, $bit_size: expr) => {
        impl TreeHash for $type {
            const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::uint($bit_size);

            fn tree_hash_type() -> TreeHashType {
                TreeHashType::Basic
            }

            fn tree_hash_packed_encoding(&self) -> PackedEncoding {
                PackedEncoding::from_slice(&self.to_le_bytes())
            }

            fn tree_hash_packing_factor() -> usize {
                HASHSIZE / ($bit_size / 8)
            }

            #[allow(clippy::cast_lossless)] // Lint does not apply to all uses of this macro.
            fn tree_hash_root(&self) -> Hash256 {
                int_to_hash256(*self as u64)
            }
        }
    };
}

impl_for_bitsize!(u8, 8);
impl_for_bitsize!(u16, 16);
impl_for_bitsize!(u32, 32);
impl_for_bitsize!(u64, 64);
impl_for_bitsize!(usize, 64);

impl TreeHash for bool {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::boolean();

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Basic
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        (*self as u8).tree_hash_packed_encoding()
    }

    fn tree_hash_packing_factor() -> usize {
        u8::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> Hash256 {
        int_to_hash256(*self as u64)
    }
}

impl<const N: usize> TreeHash for [u8; N] {
    // SSZ forbids `Vector[byte, 0]`, so an empty array has no shape and keeps the opaque one.
    const MERKLE_SHAPE: &'static MerkleShape = if N == 0 {
        &MerkleShape::opaque()
    } else {
        &MerkleShape::vector(u8::MERKLE_SHAPE, N)
    };

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Vector
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("Vector should never be packed.")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("Vector should never be packed.")
    }

    fn tree_hash_root(&self) -> Hash256 {
        let values_per_chunk = BYTES_PER_CHUNK;
        let minimum_chunk_count = N.div_ceil(values_per_chunk);
        merkle_root(self, minimum_chunk_count)
    }
}

impl TreeHash for U128 {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::uint(128);

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Basic
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        PackedEncoding::from_slice(&self.to_le_bytes::<{ Self::BYTES }>())
    }

    fn tree_hash_packing_factor() -> usize {
        2
    }

    fn tree_hash_root(&self) -> Hash256 {
        Hash256::right_padding_from(&self.to_le_bytes::<{ Self::BYTES }>())
    }
}

impl TreeHash for U256 {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::uint(256);

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Basic
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        PackedEncoding::from(self.to_le_bytes::<{ Self::BYTES }>())
    }

    fn tree_hash_packing_factor() -> usize {
        1
    }

    fn tree_hash_root(&self) -> Hash256 {
        Hash256::from(self.to_le_bytes::<{ Self::BYTES }>())
    }
}

impl TreeHash for Address {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::vector(u8::MERKLE_SHAPE, 20);

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Vector
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("Vector should never be packed.")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("Vector should never be packed.")
    }

    fn tree_hash_root(&self) -> Hash256 {
        let mut result = [0; 32];
        result[0..20].copy_from_slice(self.as_slice());
        Hash256::from_slice(&result)
    }
}

// This implementation covers `Hash256`/`B256` as well.
impl<const N: usize> TreeHash for FixedBytes<N> {
    // SSZ forbids `Vector[byte, 0]`, so an empty array has no shape and keeps the opaque one.
    const MERKLE_SHAPE: &'static MerkleShape = if N == 0 {
        &MerkleShape::opaque()
    } else {
        &MerkleShape::vector(u8::MERKLE_SHAPE, N)
    };

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Vector
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("Vector should never be packed.")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("Vector should never be packed.")
    }

    fn tree_hash_root(&self) -> Hash256 {
        self.0.tree_hash_root()
    }
}

// A shared or owned pointer hashes as the value it points to, so it has the value's shape.
macro_rules! impl_for_pointer {
    ($pointer: ident) => {
        impl<T: TreeHash> TreeHash for $pointer<T> {
            const MERKLE_SHAPE: &'static MerkleShape = T::MERKLE_SHAPE;

            fn tree_hash_type() -> TreeHashType {
                T::tree_hash_type()
            }

            fn tree_hash_packed_encoding(&self) -> PackedEncoding {
                self.as_ref().tree_hash_packed_encoding()
            }

            fn tree_hash_packing_factor() -> usize {
                T::tree_hash_packing_factor()
            }

            fn tree_hash_root(&self) -> Hash256 {
                self.as_ref().tree_hash_root()
            }
        }
    };
}

impl_for_pointer!(Arc);
impl_for_pointer!(Box);
impl_for_pointer!(Rc);

/// A helper function providing common functionality for finding the Merkle root of some bytes that
/// represent a bitfield.
pub fn bitfield_bytes_tree_hash_root<N: Unsigned>(bytes: &[u8]) -> Hash256 {
    let byte_size = N::to_usize().div_ceil(8);
    let leaf_count = byte_size.div_ceil(BYTES_PER_CHUNK);

    let mut hasher = MerkleHasher::with_leaves(leaf_count);

    hasher
        .write(bytes)
        .expect("bitfield should not exceed tree hash leaf limit");

    hasher
        .finish()
        .expect("bitfield tree hash buffer should not exceed leaf limit")
}

impl<N: Unsigned + Clone> TreeHash for Bitfield<Variable<N>> {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::bitlist(N::USIZE);

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::List
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("List should never be packed.")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("List should never be packed.")
    }

    fn tree_hash_root(&self) -> Hash256 {
        // Note: we use `as_slice` because it does _not_ have the length-delimiting bit set (or
        // present).
        let root = bitfield_bytes_tree_hash_root::<N>(self.as_slice());
        mix_in_length(&root, self.len())
    }
}

impl TreeHash for Bitfield<Progressive> {
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::progressive_bitlist();

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::List
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("ProgressiveBitList should never be packed.")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("ProgressiveBitList should never be packed.")
    }

    fn tree_hash_root(&self) -> Hash256 {
        // XXX: This is a workaround for the fact that the internal representation of bitfields is
        // misaligned with the spec. An empty bitlist still stores a single zero byte (see
        // `bytes_for_bit_len`), which would otherwise be hashed as a (non-zero) zero chunk rather
        // than yielding the empty `merkleize_progressive([]) == Bytes32()` root.
        //
        // See:
        //
        // - https://github.com/sigp/ethereum_ssz/pull/68
        if self.is_empty() {
            return mix_in_length(&Hash256::ZERO, 0);
        }

        let mut hasher = ProgressiveMerkleHasher::new();
        hasher
            .write(self.as_slice())
            .expect("ProgressiveMerkleHasher has no leaf limit, so write cannot fail");

        let bitfield_root = hasher
            .finish()
            .expect("ProgressiveMerkleHasher has no leaf limit, so finish cannot fail");
        mix_in_length(&bitfield_root, self.len())
    }
}

impl<N: Unsigned + Clone> TreeHash for Bitfield<Fixed<N>> {
    // SSZ forbids `Bitvector[0]`, so an empty bitvector has no shape and keeps the opaque one.
    const MERKLE_SHAPE: &'static MerkleShape = if N::USIZE == 0 {
        &MerkleShape::opaque()
    } else {
        &MerkleShape::bitvector(N::USIZE)
    };

    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Vector
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("Vector should never be packed.")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("Vector should never be packed.")
    }

    fn tree_hash_root(&self) -> Hash256 {
        bitfield_bytes_tree_hash_root::<N>(self.as_slice())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use ssz::{BitList, BitVector, ProgressiveBitList};
    use std::str::FromStr;
    use typenum::{U32, U8};

    #[test]
    fn merkle_shapes() {
        // Every basic type is a `uintN` of its width, and `usize` hashes as `uint64`.
        let uint = |bits| MerkleShape::uint(bits);
        assert_eq!(*u8::MERKLE_SHAPE, uint(8));
        assert_eq!(*u16::MERKLE_SHAPE, uint(16));
        assert_eq!(*u32::MERKLE_SHAPE, uint(32));
        assert_eq!(*u64::MERKLE_SHAPE, uint(64));
        assert_eq!(*usize::MERKLE_SHAPE, uint(64));
        assert_eq!(*U128::MERKLE_SHAPE, uint(128));
        assert_eq!(*U256::MERKLE_SHAPE, uint(256));
        assert_eq!(*bool::MERKLE_SHAPE, MerkleShape::boolean());

        // Every byte array is `ByteVector[N]`, which SSZ defines as `Vector[byte, N]`.
        const UINT8: MerkleShape = MerkleShape::uint(8);
        let bytes = |length| MerkleShape::vector(&UINT8, length);
        assert_eq!(*<[u8; 7]>::MERKLE_SHAPE, bytes(7));
        assert_eq!(*Address::MERKLE_SHAPE, bytes(20));
        assert_eq!(*FixedBytes::<48>::MERKLE_SHAPE, bytes(48));
        assert_eq!(*Hash256::MERKLE_SHAPE, bytes(32));

        // A bitfield carries its capacity in bits, and a progressive one has none.
        assert_eq!(*BitVector::<U8>::MERKLE_SHAPE, MerkleShape::bitvector(8));
        assert_eq!(*BitList::<U32>::MERKLE_SHAPE, MerkleShape::bitlist(32));
        assert_eq!(
            *ProgressiveBitList::MERKLE_SHAPE,
            MerkleShape::progressive_bitlist()
        );

        // A shared or borrowed value hashes as the value, so it has the value's shape.
        assert_eq!(*Arc::<u16>::MERKLE_SHAPE, uint(16));
        assert_eq!(*Box::<u16>::MERKLE_SHAPE, uint(16));
        assert_eq!(*Rc::<u16>::MERKLE_SHAPE, uint(16));
        assert_eq!(*<&u32>::MERKLE_SHAPE, uint(32));
    }

    /// The tree kind that a shape implies.
    fn kind_of(shape: &MerkleShape) -> TreeHashType {
        match shape.kind() {
            ShapeKind::Uint { .. } | ShapeKind::Boolean => TreeHashType::Basic,
            ShapeKind::Vector { .. } | ShapeKind::Bitvector { .. } => TreeHashType::Vector,
            ShapeKind::List { .. }
            | ShapeKind::Bitlist { .. }
            | ShapeKind::ProgressiveBitlist
            | ShapeKind::ProgressiveList { .. } => TreeHashType::List,
            ShapeKind::Container { .. }
            | ShapeKind::ProgressiveContainer { .. }
            | ShapeKind::CompatibleUnion { .. }
            | ShapeKind::Opaque => TreeHashType::Container,
        }
    }

    #[test]
    fn merkle_shapes_agree_with_tree_hash_types() {
        // Invariant: every impl declares the kind of tree its root builds.
        let cases = [
            (u8::tree_hash_type(), u8::MERKLE_SHAPE),
            (u16::tree_hash_type(), u16::MERKLE_SHAPE),
            (u32::tree_hash_type(), u32::MERKLE_SHAPE),
            (u64::tree_hash_type(), u64::MERKLE_SHAPE),
            (usize::tree_hash_type(), usize::MERKLE_SHAPE),
            (U128::tree_hash_type(), U128::MERKLE_SHAPE),
            (U256::tree_hash_type(), U256::MERKLE_SHAPE),
            (bool::tree_hash_type(), bool::MERKLE_SHAPE),
            (<[u8; 7]>::tree_hash_type(), <[u8; 7]>::MERKLE_SHAPE),
            (Address::tree_hash_type(), Address::MERKLE_SHAPE),
            (
                FixedBytes::<48>::tree_hash_type(),
                FixedBytes::<48>::MERKLE_SHAPE,
            ),
            (
                BitVector::<U8>::tree_hash_type(),
                BitVector::<U8>::MERKLE_SHAPE,
            ),
            (
                BitList::<U32>::tree_hash_type(),
                BitList::<U32>::MERKLE_SHAPE,
            ),
            (
                ProgressiveBitList::tree_hash_type(),
                ProgressiveBitList::MERKLE_SHAPE,
            ),
            (Arc::<u16>::tree_hash_type(), Arc::<u16>::MERKLE_SHAPE),
            (Box::<u16>::tree_hash_type(), Box::<u16>::MERKLE_SHAPE),
            (Rc::<u16>::tree_hash_type(), Rc::<u16>::MERKLE_SHAPE),
            (<&u32>::tree_hash_type(), <&u32>::MERKLE_SHAPE),
        ];
        for (tree_hash_type, shape) in cases {
            assert_eq!(tree_hash_type, kind_of(shape), "{shape:?}");
        }
    }

    #[test]
    fn bool() {
        let mut true_bytes: Vec<u8> = vec![1];
        true_bytes.append(&mut vec![0; 31]);

        let false_bytes: Vec<u8> = vec![0; 32];

        assert_eq!(true.tree_hash_root().as_slice(), true_bytes.as_slice());
        assert_eq!(false.tree_hash_root().as_slice(), false_bytes.as_slice());
    }

    #[test]
    fn arc() {
        let one = U128::from(1);
        let one_arc = Arc::new(one);
        assert_eq!(one_arc.tree_hash_root(), one.tree_hash_root());
    }

    #[test]
    fn box_and_rc() {
        // A pointer hashes as its value: one root, one packing.
        let one = U128::from(1);
        assert_eq!(Box::new(one).tree_hash_root(), one.tree_hash_root());
        assert_eq!(Rc::new(one).tree_hash_root(), one.tree_hash_root());
        assert_eq!(
            Box::new(7u16).tree_hash_packed_encoding(),
            7u16.tree_hash_packed_encoding()
        );
        assert_eq!(
            Rc::<u16>::tree_hash_packing_factor(),
            u16::tree_hash_packing_factor()
        );
    }

    #[test]
    fn int_to_bytes() {
        assert_eq!(int_to_hash256(0).as_slice(), &[0; 32]);
        assert_eq!(
            int_to_hash256(1).as_slice(),
            &[
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0
            ]
        );
        assert_eq!(
            int_to_hash256(u64::max_value()).as_slice(),
            &[
                255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
    }

    #[test]
    fn bitvector() {
        let empty_bitvector = BitVector::<U8>::new();
        assert_eq!(empty_bitvector.tree_hash_root(), Hash256::ZERO);

        let small_bitvector_bytes = vec![0xff_u8, 0xee, 0xdd, 0xcc];
        let small_bitvector =
            BitVector::<U32>::from_bytes(small_bitvector_bytes.clone().into()).unwrap();
        assert_eq!(
            small_bitvector.tree_hash_root().as_slice()[..4],
            small_bitvector_bytes
        );
    }

    #[test]
    fn bitlist() {
        let empty_bitlist = BitList::<U8>::with_capacity(8).unwrap();
        assert_eq!(
            empty_bitlist.tree_hash_root(),
            Hash256::from_str("0x5ac78d953211aa822c3ae6e9b0058e42394dd32e5992f29f9c12da3681985130")
                .unwrap()
        );

        let mut small_bitlist = BitList::<U32>::with_capacity(4).unwrap();
        small_bitlist.set(1, true).unwrap();
        assert_eq!(
            small_bitlist.tree_hash_root(),
            Hash256::from_str("0x7eb03d394d83a389980b79897207be3a6512d964cb08978bb7f3cfc0db8cfb8a")
                .unwrap()
        );
    }

    #[test]
    fn fixed_bytes_7() {
        let data = [
            [0, 1, 2, 3, 4, 5, 6],
            [6, 5, 4, 3, 2, 1, 0],
            [0, 0, 0, 0, 0, 0, 0],
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ];
        for bytes in data {
            assert_eq!(bytes.tree_hash_root(), Hash256::right_padding_from(&bytes));
        }
    }

    #[test]
    fn address() {
        let data = [
            Address::ZERO,
            Address::repeat_byte(0xff),
            Address::right_padding_from(&[0, 1, 2, 3, 4, 5]),
            Address::left_padding_from(&[10, 9, 8, 7, 6]),
        ];
        for address in data {
            assert_eq!(
                address.tree_hash_root(),
                Hash256::right_padding_from(address.as_slice())
            );
        }
    }

    #[test]
    fn fixed_bytes_32() {
        let data = [
            Hash256::ZERO,
            Hash256::repeat_byte(0xff),
            Hash256::right_padding_from(&[0, 1, 2, 3, 4, 5]),
            Hash256::left_padding_from(&[10, 9, 8, 7, 6]),
        ];
        for bytes in data {
            assert_eq!(bytes.tree_hash_root(), bytes);
        }
    }

    #[test]
    fn fixed_bytes_48() {
        let data = [
            (
                FixedBytes::<48>::ZERO,
                "0xf5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
            ),
            (
                FixedBytes::<48>::repeat_byte(0xff),
                "0x1e3915ef9ca4ed8619d472b72fb1833448756054b4de9acb439da54dff7166aa",
            ),
        ];
        for (bytes, expected) in data {
            assert_eq!(bytes.tree_hash_root(), Hash256::from_str(expected).unwrap());
        }
    }

    // Only basic types should be packed.
    #[test]
    #[should_panic]
    fn fixed_bytes_no_packed_encoding() {
        Hash256::ZERO.tree_hash_packed_encoding();
    }

    #[test]
    #[should_panic]
    fn fixed_bytes_no_packing_factor() {
        Hash256::tree_hash_packing_factor();
    }

    #[test]
    #[should_panic]
    fn address_no_packed_encoding() {
        Address::ZERO.tree_hash_packed_encoding();
    }

    #[test]
    #[should_panic]
    fn address_no_packing_factor() {
        Address::tree_hash_packing_factor();
    }
}
