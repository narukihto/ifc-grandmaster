use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_ifc")
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = env::temp_dir().join(format!("ifc_test_{}_{}_{}", label, pid, id));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn run_ifc(args: &[&str]) -> std::process::Output {
    Command::new(bin_path())
        .args(args)
        .output()
        .expect("failed to execute ifc binary")
}

/// Deterministic xorshift64* PRNG for reproducible tests (zero dependencies).
struct Rng(u64);

impl Rng {
    fn next_u8(&mut self) -> u8 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        ((x.wrapping_mul(0x2545_F491_4F6C_DD1D)) >> 56) as u8
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u8();
        }
    }
}

fn read_first_chunk_flag(archive_path: &Path) -> u8 {
    let bytes = fs::read(archive_path).expect("read archive");
    assert!(bytes.len() > 14, "archive too short");
    assert_eq!(&bytes[0..4], b"IFC9", "invalid magic header");
    // Global header is 4 (magic) + 1 (mode) + 8 (orig total) = 13 bytes
    bytes[13]
}

#[test]
fn test_repetitive_structured_text_xml_json() {
    let dir = unique_temp_dir("text");
    let src = dir.join("structured.xml");
    let arc = dir.join("structured.ifc");
    let dst = dir.join("restored.xml");

    let mut content = String::new();
    for i in 0..400 {
        content.push_str(&format!(
            "<record id=\"{}\">\n  <class=\"item\">\"name\": \"alpha-{}\", \"active\": true, \"url\": \"https://example.com/{}\"</class>\n</div>\n",
            i,
            i % 10,
            i % 5
        ));
    }
    fs::write(&src, content.as_bytes()).expect("write structured xml");

    let c_out = run_ifc(&["c", src.to_str().unwrap(), arc.to_str().unwrap()]);
    assert!(c_out.status.success(), "compress failed: {}", String::from_utf8_lossy(&c_out.stderr));

    let orig_len = fs::metadata(&src).unwrap().len();
    let comp_len = fs::metadata(&arc).unwrap().len();
    assert!(
        comp_len * 4 < orig_len,
        "expected strong compression on repetitive text: {} -> {} bytes",
        orig_len,
        comp_len
    );
    assert_eq!(read_first_chunk_flag(&arc), 1, "expected TextFold flag (1)");

    let d_out = run_ifc(&["d", arc.to_str().unwrap(), dst.to_str().unwrap()]);
    assert!(d_out.status.success(), "decompress failed: {}", String::from_utf8_lossy(&d_out.stderr));

    let restored = fs::read(&dst).expect("read restored");
    assert_eq!(restored, content.as_bytes(), "bit-exact recovery mismatch");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_binary_numeric_pattern_delta() {
    let dir = unique_temp_dir("delta");
    let src = dir.join("waveform.bin");
    let arc = dir.join("waveform.ifc");
    let dst = dir.join("restored.bin");

    // Smoothly varying non-text binary ramp / sawtooth sequence (triggers Delta mode)
    let mut data = Vec::with_capacity(65_536);
    for i in 0..65_536usize {
        let val = ((i / 2) + ((i & 7) / 4)) as u8;
        data.push(val);
    }
    fs::write(&src, &data).expect("write binary pattern");

    let c_out = run_ifc(&["c", src.to_str().unwrap(), arc.to_str().unwrap()]);
    assert!(c_out.status.success(), "compress failed: {}", String::from_utf8_lossy(&c_out.stderr));

    assert_eq!(read_first_chunk_flag(&arc), 2, "expected Delta flag (2)");
    assert!(
        fs::metadata(&arc).unwrap().len() < data.len() as u64,
        "expected binary delta compression smaller than original"
    );

    let d_out = run_ifc(&["d", arc.to_str().unwrap(), dst.to_str().unwrap()]);
    assert!(d_out.status.success(), "decompress failed: {}", String::from_utf8_lossy(&d_out.stderr));

    assert_eq!(fs::read(&dst).unwrap(), data, "bit-exact recovery mismatch");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_incompressible_random_store_bypass() {
    let dir = unique_temp_dir("store");
    let src = dir.join("random.bin");
    let arc = dir.join("random.ifc");
    let dst = dir.join("restored.bin");

    let mut data = vec![0u8; 64 * 1024];
    let mut rng = Rng(0xDEAD_BEEF_CAFE_BABE);
    rng.fill(&mut data);
    fs::write(&src, &data).expect("write random data");

    let c_out = run_ifc(&["c", src.to_str().unwrap(), arc.to_str().unwrap()]);
    assert!(c_out.status.success(), "compress failed: {}", String::from_utf8_lossy(&c_out.stderr));

    assert_eq!(read_first_chunk_flag(&arc), 0, "expected STORE bypass flag (0)");
    let comp_len = fs::metadata(&arc).unwrap().len();
    // Header (13) + chunk hdr (13) + payload (65536) + EOS (1) = 65563 bytes
    assert!(
        comp_len <= (data.len() as u64) + 64,
        "expected zero bloat on incompressible data: {} bytes",
        comp_len
    );

    let d_out = run_ifc(&["d", arc.to_str().unwrap(), dst.to_str().unwrap()]);
    assert!(d_out.status.success(), "decompress failed: {}", String::from_utf8_lossy(&d_out.stderr));

    assert_eq!(fs::read(&dst).unwrap(), data, "bit-exact recovery mismatch");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_recursive_directory_tree_and_list() {
    let dir = unique_temp_dir("dirtree");
    let src_root = dir.join("phone_backup");
    let arc = dir.join("backup.ifc");
    let restore_root = dir.join("restored_backup");

    // Build nested folder hierarchy with empty dir, text file, binary file, and simulated media
    fs::create_dir_all(src_root.join("DCIM/Camera")).unwrap();
    fs::create_dir_all(src_root.join("Documents/Work/Nested")).unwrap();
    fs::create_dir_all(src_root.join("EmptyFolder/SubEmpty")).unwrap();

    let text_bytes = b"{\n  \"device\": \"android-arm64\",\n  \"backup\": true,\n  \"url\": \"https://example.com\"\n}\n".repeat(40);
    let mut media_bytes = vec![0u8; 32 * 1024];
    let mut rng = Rng(0x1234_5678_9ABC_DEF0);
    rng.fill(&mut media_bytes);
    let empty_file: &[u8] = &[];
    let bin_bytes: Vec<u8> = (0..10_000usize).map(|i| (i / 3) as u8).collect();

    fs::write(src_root.join("DCIM/Camera/photo.jpg"), &media_bytes).unwrap();
    fs::write(src_root.join("Documents/Work/Nested/config.json"), &text_bytes).unwrap();
    fs::write(src_root.join("Documents/empty.txt"), empty_file).unwrap();
    fs::write(src_root.join("sensor.bin"), &bin_bytes).unwrap();

    let c_out = run_ifc(&["c", src_root.to_str().unwrap(), arc.to_str().unwrap(), "--threads", "2"]);
    assert!(c_out.status.success(), "dir compress failed: {}", String::from_utf8_lossy(&c_out.stderr));

    // Verify list command inspects without extracting
    let l_out = run_ifc(&["l", arc.to_str().unwrap()]);
    assert!(l_out.status.success(), "list failed: {}", String::from_utf8_lossy(&l_out.stderr));
    let listing = String::from_utf8_lossy(&l_out.stdout);
    assert!(listing.contains("DCIM/Camera/photo.jpg"));
    assert!(listing.contains("Documents/Work/Nested/config.json"));
    assert!(listing.contains("EmptyFolder/SubEmpty/"));

    // Extract full tree
    let d_out = run_ifc(&["d", arc.to_str().unwrap(), restore_root.to_str().unwrap()]);
    assert!(d_out.status.success(), "dir decompress failed: {}", String::from_utf8_lossy(&d_out.stderr));

    // Assert every file & empty directory matches 100%
    assert!(restore_root.join("EmptyFolder/SubEmpty").is_dir());
    assert_eq!(fs::read(restore_root.join("DCIM/Camera/photo.jpg")).unwrap(), media_bytes);
    assert_eq!(fs::read(restore_root.join("Documents/Work/Nested/config.json")).unwrap(), text_bytes);
    assert_eq!(fs::read(restore_root.join("Documents/empty.txt")).unwrap(), empty_file);
    assert_eq!(fs::read(restore_root.join("sensor.bin")).unwrap(), bin_bytes);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_corrupted_archive_crc32_detection() {
    let dir = unique_temp_dir("corrupt");
    let src = dir.join("payload.txt");
    let arc = dir.join("payload.ifc");
    let dst = dir.join("out.txt");

    let mut f = File::create(&src).unwrap();
    for _ in 0..200 {
        f.write_all(b"\"status\": \"ok\", \"service\": \"ifc-grandmaster\"\n").unwrap();
    }
    drop(f);

    let c_out = run_ifc(&["c", src.to_str().unwrap(), arc.to_str().unwrap()]);
    assert!(c_out.status.success(), "compress failed: {}", String::from_utf8_lossy(&c_out.stderr));

    // Flip 1 bit inside the compressed chunk payload
    let mut arc_bytes = fs::read(&arc).unwrap();
    let flip_idx = arc_bytes.len() - 4;
    arc_bytes[flip_idx] ^= 0x01;
    fs::write(&arc, &arc_bytes).unwrap();

    let d_out = run_ifc(&["d", arc.to_str().unwrap(), dst.to_str().unwrap()]);
    assert!(!d_out.status.success(), "expected corrupted archive to fail decompression");
    let stderr = String::from_utf8_lossy(&d_out.stderr);
    assert!(
        stderr.contains("CRC32") || stderr.contains("mismatch") || stderr.contains("corrupted"),
        "expected CRC32 error message, got: {}",
        stderr
    );

    let _ = fs::remove_dir_all(&dir);
}
