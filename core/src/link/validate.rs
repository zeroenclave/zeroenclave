//! Structural check of a downloaded object without a key (sync.md §5.1).

use std::io::Read;
use std::path::Path;

use crate::stream::{CHUNK_SIZE, TAG_LEN};

const HEADER_LEN: u64 = 111;
/// Largest object accepted from the remote.
pub const MAX_OBJECT: u64 = 64 << 30;

/// Kind byte of a valid object file, or `None`.
pub fn check(path: &Path, vault_id: &[u8; 16], id: &[u8; 16]) -> Option<u8> {
    let len = std::fs::metadata(path).ok()?.len();
    if !(HEADER_LEN + TAG_LEN as u64..=MAX_OBJECT).contains(&len) {
        return None;
    }
    let mut head = [0u8; 44];
    std::fs::File::open(path).ok()?.read_exact(&mut head).ok()?;
    let kind = head[6];
    let ok = &head[..4] == b"ZENO"
        && head[4..6] == 1u16.to_be_bytes()
        && matches!(kind, 1 | 2)
        && head[7] == 0
        && &head[8..24] == vault_id
        && &head[24..40] == id
        && head[40..44] == (CHUNK_SIZE as u32).to_be_bytes()
        && body_ok(len - HEADER_LEN);
    ok.then_some(kind)
}

/// Chunk structure of crypto §8.3: `n ≥ 1`, last chunk ≥ tag, non-empty if `n > 1`.
fn body_ok(body: u64) -> bool {
    let full = (CHUNK_SIZE + TAG_LEN) as u64;
    let n = body.div_ceil(full);
    let last = body - (n - 1) * full;
    n >= 1 && last >= TAG_LEN as u64 && (n == 1 || last > TAG_LEN as u64)
}

/// Kind byte of a local object file (`0x02` = journal segment), without validation.
pub fn kind(path: &Path) -> Option<u8> {
    let mut head = [0u8; 7];
    std::fs::File::open(path).ok()?.read_exact(&mut head).ok()?;
    (&head[..4] == b"ZENO").then_some(head[6])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::VaultKey;
    use crate::object::{write_object, ObjectKind};

    #[test]
    fn accepts_real_objects_and_rejects_others() {
        let dir = tempfile::tempdir().unwrap();
        let vk = VaultKey::from_bytes([1; 32]);
        let (vid, id) = ([2u8; 16], [3u8; 16]);
        for size in [0usize, 5, CHUNK_SIZE, CHUNK_SIZE + 1] {
            let mut w = write_object(Vec::new(), &vk, vid, id, ObjectKind::Blob).unwrap();
            w.write_all(&vec![7; size]).unwrap();
            let bytes = w.finish().unwrap();
            let p = dir.path().join("o");
            std::fs::write(&p, &bytes).unwrap();
            assert_eq!(check(&p, &vid, &id), Some(1), "size {size}");
            assert_eq!(kind(&p), Some(1));
            assert_eq!(check(&p, &[9; 16], &id), None, "other vault");
            assert_eq!(check(&p, &vid, &[9; 16]), None, "other id");
            std::fs::write(&p, &bytes[..bytes.len() - 1]).unwrap();
            if size == 0 || size == CHUNK_SIZE + 1 {
                assert_eq!(check(&p, &vid, &id), None, "truncated, size {size}");
            }
            let mut bad = bytes.clone();
            bad[7] = 1;
            std::fs::write(&p, &bad).unwrap();
            assert_eq!(check(&p, &vid, &id), None);
        }
    }
}
