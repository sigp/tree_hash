pub mod impls;
mod merkle_hasher;
mod merkle_shape;
mod merkleize_padded;
mod merkleize_standard;
mod progressive_merkle_hasher;

pub use merkle_hasher::{Error, MerkleHasher};
pub use merkle_shape::{Compatibility, FieldShape, MerkleShape, ShapeKind, UnionOptionShape};
pub use merkleize_padded::merkleize_padded;
pub use merkleize_standard::merkleize_standard;
pub use progressive_merkle_hasher::{
    Error as ProgressiveMerkleHasherError, ProgressiveMerkleHasher,
};

use ethereum_hashing::{hash_fixed, ZERO_HASHES, ZERO_HASHES_MAX_INDEX};
use smallvec::SmallVec;

pub const BYTES_PER_CHUNK: usize = 32;
pub const HASHSIZE: usize = 32;
pub const MERKLE_HASH_CHUNK: usize = 2 * BYTES_PER_CHUNK;
pub const MAX_UNION_SELECTOR: u8 = 127;
pub const SMALLVEC_SIZE: usize = 32;

pub type Hash256 = alloy_primitives::B256;
pub type PackedEncoding = SmallVec<[u8; SMALLVEC_SIZE]>;

/// Convenience method for `MerkleHasher` which also provides some fast-paths for small trees.
///
/// `minimum_leaf_count` will only be used if it is greater than or equal to the minimum number of leaves that can be created from `bytes`.
pub fn merkle_root(bytes: &[u8], minimum_leaf_count: usize) -> Hash256 {
    let leaves = std::cmp::max(bytes.len().div_ceil(HASHSIZE), minimum_leaf_count);

    if leaves == 0 {
        // If there are no bytes then the hash is always zero.
        Hash256::ZERO
    } else if leaves == 1 {
        // If there is only one leaf, the hash is always those leaf bytes padded out to 32-bytes.
        let mut hash = [0; HASHSIZE];
        hash[0..bytes.len()].copy_from_slice(bytes);
        Hash256::from_slice(&hash)
    } else if leaves == 2 {
        // If there are only two leaves (this is common with BLS pubkeys), we can avoid some
        // overhead with `MerkleHasher` and just do a simple 3-node tree here.
        let mut leaves = [0; HASHSIZE * 2];
        leaves[0..bytes.len()].copy_from_slice(bytes);

        Hash256::from_slice(&hash_fixed(&leaves))
    } else {
        // If there are 3 or more leaves, use `MerkleHasher`.
        let mut hasher = MerkleHasher::with_leaves(leaves);
        hasher
            .write(bytes)
            .expect("the number of leaves is adequate for the number of bytes");
        hasher
            .finish()
            .expect("the number of leaves is adequate for the number of bytes")
    }
}

/// Returns the node created by hashing `root` and `length`.
///
/// Used in `TreeHash` for inserting the length of a list above it's root.
pub fn mix_in_length(root: &Hash256, length: usize) -> Hash256 {
    let usize_len = std::mem::size_of::<usize>();

    let mut length_bytes = [0; BYTES_PER_CHUNK];
    length_bytes[0..usize_len].copy_from_slice(&length.to_le_bytes());

    Hash256::from(ethereum_hashing::hash32_concat(
        root.as_slice(),
        &length_bytes,
    ))
}

/// Returns `Some(root)` created by hashing `root` and `selector`, if `selector <=
/// MAX_UNION_SELECTOR`. Otherwise, returns `None`.
///
/// Used in `TreeHash` for the "union" type.
///
/// ## Specification
///
/// ```ignore,text
/// mix_in_selector: Given a Merkle root root and a type selector selector ("uint256" little-endian
/// serialization) return hash(root + selector).
/// ```
///
/// https://github.com/ethereum/consensus-specs/blob/v1.1.0-beta.3/ssz/simple-serialize.md#union
pub fn mix_in_selector(root: &Hash256, selector: u8) -> Option<Hash256> {
    if selector > MAX_UNION_SELECTOR {
        return None;
    }

    let mut chunk = [0; BYTES_PER_CHUNK];
    chunk[0] = selector;

    let root = ethereum_hashing::hash32_concat(root.as_slice(), &chunk);
    Some(Hash256::from(root))
}

/// Returns the node created by hashing `root` and the packed `active_fields` bitvector chunk.
///
/// Used in `TreeHash` for the progressive container type.
pub fn mix_in_active_fields(root: &Hash256, active_fields: [u8; BYTES_PER_CHUNK]) -> Hash256 {
    Hash256::from(ethereum_hashing::hash32_concat(
        root.as_slice(),
        &active_fields,
    ))
}

/// Returns a cached padding node for a given height.
fn get_zero_hash(height: usize) -> &'static [u8] {
    if height <= ZERO_HASHES_MAX_INDEX {
        &ZERO_HASHES[height]
    } else {
        panic!("Tree exceeds MAX_TREE_DEPTH of {}", ZERO_HASHES_MAX_INDEX)
    }
}

#[derive(Debug, PartialEq, Clone)]
pub enum TreeHashType {
    Basic,
    Vector,
    List,
    Container,
}

pub trait TreeHash {
    /// The Merkleization of this type, which decides its compatibility with other types.
    ///
    /// The shape must describe the tree that the root builds, and agree with the tree hash type.
    /// A wrong shape lets an illegal compatible union compile.
    ///
    /// The default is opaque.
    /// A compatible union then refuses this type as an option, unless the other option is spelled with the same type.
    /// That identity applies to a whole option only: an opaque type inside two different options is refused.
    ///
    /// Build the shape with the constructors of the shape type, which refuse an illegal type at compile time.
    ///
    /// Source: [EIP-8016, Compatible Merkleization][compat].
    ///
    /// [compat]: https://github.com/ethereum/EIPs/blob/f2a1996987ca6753f026f7265dfac9c036bcfa58/EIPS/eip-8016.md#compatible-merkleization
    const MERKLE_SHAPE: &'static MerkleShape = &MerkleShape::opaque();

    fn tree_hash_type() -> TreeHashType;

    fn tree_hash_packed_encoding(&self) -> PackedEncoding;

    fn tree_hash_packing_factor() -> usize;

    fn tree_hash_root(&self) -> Hash256;
}

/// Punch through references.
impl<T> TreeHash for &T
where
    T: TreeHash,
{
    const MERKLE_SHAPE: &'static MerkleShape = T::MERKLE_SHAPE;

    fn tree_hash_type() -> TreeHashType {
        T::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        T::tree_hash_packed_encoding(*self)
    }

    fn tree_hash_packing_factor() -> usize {
        T::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> Hash256 {
        T::tree_hash_root(*self)
    }
}

#[macro_export]
macro_rules! tree_hash_ssz_encoding_as_vector {
    ($type: ident) => {
        impl tree_hash::TreeHash for $type {
            fn tree_hash_type() -> tree_hash::TreeHashType {
                tree_hash::TreeHashType::Vector
            }

            fn tree_hash_packed_encoding(&self) -> PackedEncoding {
                unreachable!("Vector should never be packed.")
            }

            fn tree_hash_packing_factor() -> usize {
                unreachable!("Vector should never be packed.")
            }

            fn tree_hash_root(&self) -> Vec<u8> {
                tree_hash::merkle_root(&ssz::ssz_encode(self))
            }
        }
    };
}

#[macro_export]
macro_rules! tree_hash_ssz_encoding_as_list {
    ($type: ident) => {
        impl tree_hash::TreeHash for $type {
            fn tree_hash_type() -> tree_hash::TreeHashType {
                tree_hash::TreeHashType::List
            }

            fn tree_hash_packed_encoding(&self) -> PackedEncoding {
                unreachable!("List should never be packed.")
            }

            fn tree_hash_packing_factor() -> usize {
                unreachable!("List should never be packed.")
            }

            fn tree_hash_root(&self) -> Vec<u8> {
                ssz::ssz_encode(self).tree_hash_root()
            }
        }
    };
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn mix_length() {
        let hash = {
            let mut preimage = vec![42; BYTES_PER_CHUNK];
            preimage.append(&mut vec![42]);
            preimage.append(&mut vec![0; BYTES_PER_CHUNK - 1]);
            ethereum_hashing::hash(&preimage)
        };

        assert_eq!(
            mix_in_length(&Hash256::from_slice(&[42; BYTES_PER_CHUNK]), 42).as_slice(),
            &hash[..]
        );
    }

    #[test]
    fn mix_active_fields() {
        let root = Hash256::from_slice(&[42; BYTES_PER_CHUNK]);
        // A multi-bit packed vector (bits 0 and 2 set) so an argument swap or wrong-bytes
        // regression would be visible.
        let mut active_fields = [0u8; BYTES_PER_CHUNK];
        active_fields[0] = 0b0000_0101;

        assert_eq!(
            mix_in_active_fields(&root, active_fields),
            Hash256::from(ethereum_hashing::hash32_concat(
                root.as_slice(),
                &active_fields
            ))
        );
    }
}
