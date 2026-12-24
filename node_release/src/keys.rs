//! The release keys every platform builds in (ATLAS MAIL-FD18A1EB, decision 48266). The private parts are held by root
//! on the server; the reserve signs only to replace the primary.
use crate::{Key, Role};
const fn key(hex: &str, role: Role, test: bool) -> Key {
    const fn digit(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("a key is lowercase hex"),
        }
    }
    let (h, mut public, mut i) = (hex.as_bytes(), [0; 32], 0);
    assert!(h.len() == 64);
    while i < 32 {
        public[i] = digit(h[2 * i]) << 4 | digit(h[2 * i + 1]);
        i += 1;
    }
    Key { public, role, test }
}
pub const RELEASE: [Key; 2] = [
    key("8fc2d832ba22f28c5ac181ff123a5784e50ea847a5b3a9799473d9482d3f1b92", Role::Primary, false),
    key("d0bba642eb221a9ba5881956b6371d0a1fde2be7dbdc8d73098f04889ad572c1", Role::Reserve, false),
];
/// The pair of the shared vectors, for tests only. Never both pairs in one program: a test reserve could retire the
/// real primary.
pub const TEST: [Key; 2] = [
    key("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c", Role::Primary, true),
    key("8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394", Role::Reserve, true),
];
