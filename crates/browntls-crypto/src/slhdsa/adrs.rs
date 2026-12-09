//! The 32-byte hash address `ADRS` (FIPS 205 §4.2) and its 22-byte
//! compressed form `ADRSc` for the SHA2 parameter sets (§11.2).

/// Address types (FIPS 205 §4.2).
pub(super) const WOTS_HASH: u32 = 0;
pub(super) const WOTS_PK: u32 = 1;
pub(super) const TREE: u32 = 2;
pub(super) const FORS_TREE: u32 = 3;
pub(super) const FORS_ROOTS: u32 = 4;
pub(super) const WOTS_PRF: u32 = 5;
pub(super) const FORS_PRF: u32 = 6;

/// A hash address: layer (4 bytes), tree (12 bytes), type (4 bytes) and
/// three type-specific 4-byte words, all big-endian.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Adrs(pub(super) [u8; 32]);

impl Adrs {
    fn set_word(&mut self, at: usize, v: u32) {
        self.0[at..at + 4].copy_from_slice(&v.to_be_bytes());
    }

    fn word(&self, at: usize) -> u32 {
        let mut w = [0u8; 4];
        w.copy_from_slice(&self.0[at..at + 4]);
        u32::from_be_bytes(w)
    }

    /// `setLayerAddress`.
    pub(super) fn set_layer(&mut self, layer: u32) {
        self.set_word(0, layer);
    }

    /// `setTreeAddress`: the 12-byte tree address, of which the top four
    /// bytes are always zero here (`h - h' <= 64`).
    pub(super) fn set_tree(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    /// `setTypeAndClear`: sets the type and zeroes the last 12 bytes.
    pub(super) fn set_type_and_clear(&mut self, ty: u32) {
        self.set_word(16, ty);
        self.0[20..32].fill(0);
    }

    /// `setKeyPairAddress`.
    pub(super) fn set_keypair(&mut self, i: u32) {
        self.set_word(20, i);
    }

    /// `getKeyPairAddress`.
    pub(super) fn keypair(&self) -> u32 {
        self.word(20)
    }

    /// `setChainAddress`.
    pub(super) fn set_chain(&mut self, i: u32) {
        self.set_word(24, i);
    }

    /// `setTreeHeight` (the same word as the chain address).
    pub(super) fn set_tree_height(&mut self, z: u32) {
        self.set_word(24, z);
    }

    /// `setHashAddress`.
    pub(super) fn set_hash(&mut self, i: u32) {
        self.set_word(28, i);
    }

    /// `setTreeIndex` (the same word as the hash address).
    pub(super) fn set_tree_index(&mut self, i: u32) {
        self.set_word(28, i);
    }

    /// A copy with type `ty` (the last 12 bytes cleared) and key pair
    /// address `keypair`: the usual first steps of a derived address.
    pub(super) fn with_type_keypair(&self, ty: u32, keypair: u32) -> Self {
        let mut a = *self;
        a.set_type_and_clear(ty);
        a.set_keypair(keypair);
        a
    }

    /// `ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]`.
    pub(super) fn compressed(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..22].copy_from_slice(&self.0[20..32]);
        c
    }

    /// The address as four little-endian Keccak lanes.
    pub(super) fn lanes(&self) -> [u64; 4] {
        let (chunks, _) = self.0.as_chunks::<8>();
        core::array::from_fn(|i| u64::from_le_bytes(chunks[i]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let mut a = Adrs::default();
        a.set_layer(0x0102_0304);
        a.set_tree(0x1112_1314_1516_1718);
        a.set_type_and_clear(FORS_TREE);
        a.set_keypair(0x2122_2324);
        a.set_tree_height(0x3132_3334);
        a.set_tree_index(0x4142_4344);
        let expected: [u8; 32] = [
            1, 2, 3, 4, 0, 0, 0, 0, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0, 0, 0, 3,
            0x21, 0x22, 0x23, 0x24, 0x31, 0x32, 0x33, 0x34, 0x41, 0x42, 0x43, 0x44,
        ];
        assert_eq!(a.0, expected);
        assert_eq!(a.keypair(), 0x2122_2324);
        let c = a.compressed();
        assert_eq!(c[0], 4);
        assert_eq!(&c[1..9], &expected[8..16]);
        assert_eq!(c[9], 3);
        assert_eq!(&c[10..], &expected[20..]);
        a.set_type_and_clear(WOTS_PK);
        assert_eq!(
            &a.0[16..],
            &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(a.lanes()[0], u64::from_le_bytes([1, 2, 3, 4, 0, 0, 0, 0]));
    }
}
