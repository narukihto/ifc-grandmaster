# ifc-grandmaster

**Universal Multi-Threaded Bounded-Memory Compression & Directory Archiving Engine**

`ifc-grandmaster` is a production-grade, **zero-dependency Rust** (`std` only) compression and recursive directory archiving engine engineered specifically for ARM64 mobile devices (Android/Termux) as well as Linux, Windows, and macOS.

It compiles completely offline with zero external crates, links statically on Android/Linux via `musl`, and caps peak memory strictly under **65 MB** regardless of input size—even when backing up 100+ GB phone folders.

---

## Core Architecture

1. **Native Recursive Directory Archiving (Zero `tar`/`zip`)**
   - Recursively walks directory trees with `std::fs::read_dir` and frames entries into a unified binary stream:
     - `[EntryType: u8]` (`0` = File, `1` = EmptyDir, `2` = EndOfArchive)
     - `[RelativePathLen: u16 LE][RelativePathUTF8]` (normalized with `/` separators for cross-platform portability)
     - For files: `[FileSize: u64 LE][RawFileBytes...]` streamed in buffered chunks
   - Decompression detects single-file vs directory-tree mode automatically, recreates nested directories, verifies exact byte counts, and sanitizes paths to block directory-traversal attacks (`..`, absolute prefixes, Windows drive letters).

2. **Content-Aware Adaptive Pre-Processor**
   - Analyzes each **4 MB** chunk (Shannon entropy + structural byte heuristics):
     - **Text/Markup Folding (`Flag = 1`)**: Reversibly folds common XML/HTML/JSON/code tokens using escape byte `0x1B` before entropy coding.
     - **Binary/Executable Delta Mode (`Flag = 2`)**: Applies reversible byte-stride delta encoding (`b[i] - b[i-1]`) when adjacent byte correlation is strong.
     - **High-Entropy Bypass (`Flag = 0`, `STORE`)**: Detects already-compressed media (`.mp4`, `.jpg`, `.png`, `.mp3`, `.zip`, random streams) and stores chunks raw without wasting CPU or expanding size.

3. **Turbo-Bounded Context Mixing & 64-Bit Arithmetic Coder**
   - **Strictly Bounded Table**: Flat fixed-size direct-mapped table of **8 orders × 16,384 slots** (`u16` counters + `u32` verification tags) — no dynamic `HashMap` growth.
   - Graceful aging: `>>= 2` on tag collision, `>>= 1` on counter overflow, preserving learned statistics within constant memory.
   - **Single-Pass Rolling FNV-1a Hash**: Computes order `0..7` context hashes in one tight loop per byte.
   - **Long-Range Match Model**: Fixed **64K** hash chain per chunk searching matches up to **128 bytes** with quadratic/cubic probability boosting.
   - **64-Bit Arithmetic Coding**: Exact `u128`-intermediate subdivision (`HALF`, `QUARTER`, `THREE_QUARTERS`) with bit-level renormalization and E3 underflow scaling.

4. **Parallel Multi-Core Pipeline (`std::thread`)**
   - Uses `std::thread::available_parallelism()` and bounded `std::sync::mpsc::sync_channel` queues so worker threads stay fed without blowing mobile RAM.
   - Portable **`IFC9`** container format:
     - **Global Header**: `[Magic: b"IFC9" (4B)] [ArchiveMode: u8 (0=SingleFile, 1=DirectoryTree)] [OriginalTotalBytes: u64 LE (8B)]`
     - **Per-Chunk Frame**: `[Flags: u8] [OrigChunkLen: u32 LE] [CompLen: u32 LE] [IEEE 802.3 CRC32: u32 LE] [Payload]`
     - **End-Of-Stream Marker**: `[0xFFu8]`

---

## Performance Characteristics (Representative Profile)

| Workload Type | Mode Selected | Typical Ratio | Typical Throughput (ARM64 8-core) | Peak RAM |
| :--- | :--- | :---: | :---: | :---: |
| Repetitive XML / JSON / Logs | TextFold + CM + AC64 | 5% – 18% | High (parallel 4 MB chunks) | < 65 MB |
| Numeric / Structured Binary | Delta + CM + AC64 | 35% – 65% | High (parallel 4 MB chunks) | < 65 MB |
| Already-Compressed Media (`.jpg`, `.mp4`, `.zip`) | `STORE` Bypass | ~100% (no bloat) | Disk I/O bound (~500+ MB/s) | < 65 MB |
| Mixed Phone Backup Folder | Auto Per-Chunk | Workload-dependent | Multi-core streaming | < 65 MB |

> Note: Actual throughput and ratio depend on storage speed, CPU frequency scaling, and content entropy. Run `ifc b <path>` on your target device for exact measurements.

---

## Download Prebuilt Binaries (GitHub Actions)

1. Open the repository's **Actions** tab or **Releases** page on GitHub.
2. Select the latest **IFC Grandmaster** release (or workflow run artifact).
3. Download the binary for your platform:
   - **Android / ARM64 (Termux):** `ifc-android-arm64` *(static `musl` binary — no glibc errors)*
   - **Linux x86_64:** `ifc-linux-x86_64`
   - **Windows x86_64:** `ifc-windows-x86_64.exe`
   - **macOS Apple Silicon:** `ifc-macos-arm64`
4. Verify integrity against `SHA256SUMS.txt` if desired.

---

## Usage on Android (Termux)

```bash
# Grant Termux storage access (first time only)
termux-setup-storage

# Make the downloaded binary executable
chmod +x ./ifc-android-arm64

# Compress an entire phone folder (photos, videos, subfolders, empty dirs)
./ifc-android-arm64 c /sdcard/DCIM/Camera backup.ifc

# Compress with explicit thread count (e.g., 4 threads to save battery)
./ifc-android-arm64 c /sdcard/Documents docs.ifc --threads 4

# Compress a single large file
./ifc-android-arm64 c /sdcard/Download/dataset.json dataset.ifc

# List contents inside an archive without extracting
./ifc-android-arm64 l backup.ifc

# Decompress and verify every chunk's IEEE 802.3 CRC32
./ifc-android-arm64 d backup.ifc /sdcard/Restore/Camera

# Benchmark compress + decompress + bit-exact verification
./ifc-android-arm64 b /sdcard/Documents
```

---

## CLI Reference

```text
ifc c <input_file_or_folder> <output.ifc> [--threads N]
ifc d <input.ifc> <output_file_or_folder>
ifc l <input.ifc>
ifc b <input_file_or_folder>
```

---

## Building from Source & Testing

```bash
# Build optimized release binary (zero external crates needed)
cargo build --release

# Run full automated integration test suite
cargo test --release
```

---

## Repository Structure

```text
ifc-grandmaster/
├── .github/workflows/build-release.yml   # CI test + cross-platform static builds + Release publishing
├── src/main.rs                           # Complete zero-dependency engine & CLI
├── tests/integration_test.rs             # Automated bit-exact & corruption verification suite
├── Cargo.toml                            # Zero dependencies + mobile release profile
└── README.md                             # Documentation & Termux commands
```
