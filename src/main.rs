use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Instant;

// ============================================================================
// FORMAT CONSTANTS (IFC9)
// ============================================================================

const MAGIC: &[u8; 4] = b"IFC9";
const MODE_SINGLE_FILE: u8 = 0;
const MODE_DIR_TREE: u8 = 1;

const FLAG_STORE: u8 = 0;
const FLAG_TEXT_FOLD: u8 = 1;
const FLAG_DELTA: u8 = 2;

const EOS_MARKER: u8 = 0xFF;

// Virtual Archive Entry Types
const ENTRY_FILE: u8 = 0;
const ENTRY_EMPTY_DIR: u8 = 1;
const ENTRY_END_OF_ARCHIVE: u8 = 2;

// Chunking & Pre-Processor Constants
const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MB chunks for mobile ARM64 L3/RAM balance
const IO_BUF_SIZE: usize = 64 * 1024;
const ESCAPE_BYTE: u8 = 0x1B;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.75;

// Context Mixing Constants (Strictly Bounded Memory)
const NUM_ORDERS: usize = 8;
const ORDER_SLOTS: usize = 16_384; // 8 orders * 16,384 slots * 8 bytes = 1 MB per worker
const ORDER_MASK: usize = ORDER_SLOTS - 1;
const PROB_SCALE: u128 = 4096;
const PROB_BITS: u32 = 12;

// Match Model Constants (Fixed 64K Ring Buffer)
const MATCH_WIN: usize = 65_536;
const MATCH_MASK: usize = MATCH_WIN - 1;
const MAX_MATCH_LEN: usize = 128;
const MAX_CHAIN_STEPS: usize = 8;

// 64-Bit Arithmetic Coder Constants
const HALF: u64 = 1u64 << 63;
const QUARTER: u64 = 1u64 << 62;
const THREE_QUARTERS: u64 = HALF | QUARTER;

// Reversible Text/Markup Folding Dictionary (Ordered longest-first for greedy matching)
const TEXT_TOKENS: &[&[u8]] = &[
    b"function ",
    b"https://",
    b"http://",
    b"return ",
    b"struct ",
    b"string",
    b"class=",
    b"style=",
    b"xmlns=",
    b"false",
    b"const ",
    b"pub fn ",
    b"impl ",
    b"match ",
    b"true",
    b"null",
    b"</div>",
    b"</span>",
    b"</script>",
    b"<div>",
    b"<span>",
    b"<script",
    b"utf-8",
    b"\": \"",
    b"\", \"",
    b"\": ",
    b"\",",
    b"\r\n",
    b"    ",
    b"  ",
    b"/>",
    b"</",
    b"{\n",
    b"}\n",
    b"==",
    b"!=",
    b"->",
    b"::",
    b"&&",
    b"||",
];

// ============================================================================
// IEEE 802.3 CRC32 (Compile-Time 256-Entry Lookup Table)
// ============================================================================

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320u32 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

#[inline]
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = CRC32_TABLE[idx] ^ (crc >> 8);
    }
    !crc
}

// ============================================================================
// ENTROPY ANALYSIS & CONTENT-AWARE PRE-PROCESSOR
// ============================================================================

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn is_text_like(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let sample_len = data.len().min(65_536);
    let mut printable = 0usize;
    let mut markup_hints = 0usize;
    for &b in &data[..sample_len] {
        if (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
            printable += 1;
            if b == b'<' || b == b'>' || b == b'{' || b == b'}' || b == b'"' || b == b':' || b == b'=' {
                markup_hints += 1;
            }
        }
    }
    let ratio = (printable as f64) / (sample_len as f64);
    ratio >= 0.85 && markup_hints >= 8
}

fn text_fold_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let n = input.len();
    while i < n {
        let b = input[i];
        if b == ESCAPE_BYTE {
            out.push(ESCAPE_BYTE);
            out.push(0);
            i += 1;
            continue;
        }
        let mut matched = false;
        // Quick skip check: only test token table on plausible starter bytes
        if matches!(
            b,
            b'f' | b'h'
                | b'r'
                | b's'
                | b'c'
                | b'x'
                | b'p'
                | b'i'
                | b'm'
                | b't'
                | b'n'
                | b'<'
                | b'u'
                | b'"'
                | b'\r'
                | b' '
                | b'/'
                | b'{'
                | b'}'
                | b'='
                | b'!'
                | b'-'
                | b':'
                | b'&'
        ) {
            let rem = &input[i..];
            for (idx, tok) in TEXT_TOKENS.iter().enumerate() {
                if rem.len() >= tok.len() && rem.starts_with(tok) {
                    out.push(ESCAPE_BYTE);
                    out.push((idx + 1) as u8);
                    i += tok.len();
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            out.push(b);
            i += 1;
        }
    }
    out
}

fn text_fold_decode(input: &[u8], expected_len: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len);
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == ESCAPE_BYTE {
            i += 1;
            if i >= input.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Truncated escape sequence in text-folded chunk",
                ));
            }
            let code = input[i];
            if code == 0 {
                out.push(ESCAPE_BYTE);
            } else {
                let idx = (code - 1) as usize;
                if idx >= TEXT_TOKENS.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid token index in text-folded chunk",
                    ));
                }
                out.extend_from_slice(TEXT_TOKENS[idx]);
            }
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    if out.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Text-fold decoded length mismatch: expected {}, got {}",
                expected_len,
                out.len()
            ),
        ));
    }
    Ok(out)
}

fn delta_encode(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len());
    let mut prev = 0u8;
    for &b in input {
        out.push(b.wrapping_sub(prev));
        prev = b;
    }
    out
}

fn delta_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut prev = 0u8;
    for &d in input {
        let v = prev.wrapping_add(d);
        out.push(v);
        prev = v;
    }
    out
}

// ============================================================================
// TURBO-BOUNDED CONTEXT MIXING MODEL (8 Orders x 16,384 Slots = 1 MB Flat Array)
// ============================================================================

#[derive(Clone, Copy)]
struct CtxSlot {
    c0: u16,
    c1: u16,
    tag: u32,
}

impl Default for CtxSlot {
    fn default() -> Self {
        Self {
            c0: 1,
            c1: 1,
            tag: 0,
        }
    }
}

struct ContextModel {
    tables: Box<[[CtxSlot; ORDER_SLOTS]; NUM_ORDERS]>,
}

impl ContextModel {
    fn new() -> Self {
        Self {
            tables: Box::new([[CtxSlot::default(); ORDER_SLOTS]; NUM_ORDERS]),
        }
    }

    #[inline]
    fn reset(&mut self) {
        for table in self.tables.iter_mut() {
            for slot in table.iter_mut() {
                *slot = CtxSlot::default();
            }
        }
    }

    /// Compute rolling FNV-1a hashes for orders 0..7 in a single tight pass.
    #[inline]
    fn compute_hashes(history: &[u8; 8]) -> [u32; NUM_ORDERS] {
        const FNV_OFFSET: u32 = 0x811C_9DC5;
        const FNV_PRIME: u32 = 0x0100_0193;
        let mut h = FNV_OFFSET;
        let mut hashes = [0u32; NUM_ORDERS];
        // history[7] is the most recent byte, history[0] is oldest
        for order in 0..NUM_ORDERS {
            let b = history[7 - order] as u32;
            h ^= b;
            h = h.wrapping_mul(FNV_PRIME);
            hashes[order] = h;
        }
        hashes
    }

    #[inline]
    fn mix_and_predict(&self, hashes: &[u32; NUM_ORDERS], bit_ctx: u32) -> (u32, [usize; NUM_ORDERS], [u32; NUM_ORDERS]) {
        const ORDER_WEIGHTS: [u64; NUM_ORDERS] = [1, 2, 4, 7, 11, 16, 22, 28];
        let mut weighted_p1: u64 = 0;
        let mut total_w: u64 = 0;
        let mut indices = [0usize; NUM_ORDERS];
        let mut tags = [0u32; NUM_ORDERS];

        for order in 0..NUM_ORDERS {
            let mixed = hashes[order].wrapping_mul(0x9E37_79B9) ^ bit_ctx.wrapping_mul(0x85EB_CA6B);
            let idx = (mixed as usize) & ORDER_MASK;
            let tag = mixed ^ (order as u32).wrapping_mul(0xC2B2_AE35);
            indices[order] = idx;
            tags[order] = tag;

            let slot = self.tables[order][idx];
            if slot.tag == tag {
                let c0 = slot.c0 as u64;
                let c1 = slot.c1 as u64;
                let sum = c0 + c1;
                if sum > 0 {
                    let p = (c1 << PROB_BITS) / sum;
                    let w = ORDER_WEIGHTS[order];
                    weighted_p1 += p * w;
                    total_w += w;
                }
            }
        }

        let p1 = if total_w > 0 {
            (weighted_p1 / total_w) as u32
        } else {
            (PROB_SCALE / 2) as u32
        };
        (p1.clamp(1, (PROB_SCALE - 1) as u32), indices, tags)
    }

    #[inline]
    fn update(&mut self, indices: &[usize; NUM_ORDERS], tags: &[u32; NUM_ORDERS], bit: u8) {
        for order in 0..NUM_ORDERS {
            let slot = &mut self.tables[order][indices[order]];
            let tag = tags[order];
            if slot.tag != tag {
                // Graceful bit-shift aging on hash collision
                slot.c0 = (slot.c0 >> 2).max(1);
                slot.c1 = (slot.c1 >> 2).max(1);
                slot.tag = tag;
            }
            if bit == 1 {
                slot.c1 = slot.c1.saturating_add(1);
            } else {
                slot.c0 = slot.c0.saturating_add(1);
            }
            // Graceful bit-shift aging on counter overflow
            if slot.c0 >= 16_384 || slot.c1 >= 16_384 {
                slot.c0 = (slot.c0 >> 1).max(1);
                slot.c1 = (slot.c1 >> 1).max(1);
            }
        }
    }
}

// ============================================================================
// LONG-RANGE MATCH MODEL (Fixed 64K Hash Chain per Chunk)
// ============================================================================

struct MatchModel {
    head: Vec<i32>,
    chain: Vec<i32>,
    match_pos: Option<usize>,
    match_len: usize,
    active_byte: u8,
}

impl MatchModel {
    fn new() -> Self {
        Self {
            head: vec![-1; MATCH_WIN],
            chain: vec![-1; MATCH_WIN],
            match_pos: None,
            match_len: 0,
            active_byte: 0,
        }
    }

    fn reset(&mut self) {
        self.head.fill(-1);
        self.chain.fill(-1);
        self.match_pos = None;
        self.match_len = 0;
        self.active_byte = 0;
    }

    #[inline]
    fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
        let h = ((b0 as usize) << 16) ^ ((b1 as usize) << 8) ^ (b2 as usize);
        (h.wrapping_mul(0x1E35_A7BD)) & MATCH_MASK
    }

    #[inline]
    fn prepare_byte(&mut self, buf: &[u8], pos: usize) {
        if pos < 3 {
            self.match_pos = None;
            self.match_len = 0;
            return;
        }
        // Extend existing match if still active
        if let Some(mp) = self.match_pos {
            if mp < pos && buf[mp - 1] == buf[pos - 1] {
                self.match_len = (self.match_len + 1).min(MAX_MATCH_LEN);
                self.active_byte = buf[mp];
                return;
            }
        }
        // Search 64K hash chain for best backward match
        let h = Self::hash3(buf[pos - 3], buf[pos - 2], buf[pos - 1]);
        let mut cand = self.head[h];
        let mut best_pos: Option<usize> = None;
        let mut best_len = 0usize;
        let mut steps = 0usize;
        while cand >= 0 && steps < MAX_CHAIN_STEPS {
            let cp = cand as usize;
            if cp >= pos || pos - cp >= MATCH_WIN {
                break;
            }
            if cp + 1 < pos {
                let max_back = (pos - 1).min(cp).min(MAX_MATCH_LEN);
                let mut len = 0usize;
                while len < max_back && buf[pos - 1 - len] == buf[cp - len] {
                    len += 1;
                }
                if len >= 3 && len > best_len {
                    best_len = len;
                    best_pos = Some(cp + 1);
                    if len >= MAX_MATCH_LEN {
                        break;
                    }
                }
            }
            cand = self.chain[cp & MATCH_MASK];
            steps += 1;
        }
        if let Some(bp) = best_pos {
            self.match_pos = Some(bp);
            self.match_len = best_len;
            self.active_byte = buf[bp];
        } else {
            self.match_pos = None;
            self.match_len = 0;
        }
    }

    /// Boost base probability using quadratic/cubic scaling when a match is active.
    #[inline]
    fn blend_prob(&self, base_p1: u32, bit_index: usize) -> u32 {
        if self.match_pos.is_none() || self.match_len < 3 {
            return base_p1;
        }
        let predicted_bit = (self.active_byte >> bit_index) & 1;
        let l = self.match_len.min(MAX_MATCH_LEN) as u64;
        // Quadratic/cubic-inspired confidence weight in [0, 3968]
        let conf = ((l * l * 48) + (l * l * l / 32)).min(3800) as u32;
        let match_p1 = if predicted_bit == 1 {
            (PROB_SCALE as u32) - 2
        } else {
            2
        };
        let inv_conf = (PROB_SCALE as u32) - conf;
        let blended = ((base_p1 as u64) * (inv_conf as u64) + (match_p1 as u64) * (conf as u64))
            >> PROB_BITS;
        (blended as u32).clamp(1, (PROB_SCALE - 1) as u32)
    }

    #[inline]
    fn notify_bit(&mut self, bit_index: usize, actual_bit: u8) {
        if self.match_pos.is_some() {
            let predicted_bit = (self.active_byte >> bit_index) & 1;
            if actual_bit != predicted_bit {
                self.match_pos = None;
                self.match_len = 0;
            }
        }
    }

    #[inline]
    fn finish_byte(&mut self, buf: &[u8], pos: usize) {
        if let Some(mp) = self.match_pos {
            self.match_pos = Some(mp + 1);
        }
        if pos >= 2 {
            let h = Self::hash3(buf[pos - 2], buf[pos - 1], buf[pos]);
            self.chain[pos & MATCH_MASK] = self.head[h];
            self.head[h] = pos as i32;
        }
    }
}

// ============================================================================
// 64-BIT ARITHMETIC CODER (Exact u128 Intermediate Subdivision)
// ============================================================================

struct BitWriter {
    buf: Vec<u8>,
    cur: u8,
    bits: u8,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            cur: 0,
            bits: 0,
        }
    }

    #[inline]
    fn write_bit(&mut self, bit: u8) {
        self.cur = (self.cur << 1) | (bit & 1);
        self.bits += 1;
        if self.bits == 8 {
            self.buf.push(self.cur);
            self.cur = 0;
            self.bits = 0;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.cur <<= 8 - self.bits;
            self.buf.push(self.cur);
        }
        self.buf
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_idx: usize,
    bit_idx: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_idx: 0,
            bit_idx: 0,
        }
    }

    #[inline]
    fn read_bit(&mut self) -> u64 {
        if self.byte_idx >= self.data.len() {
            return 0;
        }
        let bit = (self.data[self.byte_idx] >> (7 - self.bit_idx)) & 1;
        self.bit_idx += 1;
        if self.bit_idx == 8 {
            self.bit_idx = 0;
            self.byte_idx += 1;
        }
        bit as u64
    }
}

struct ArithmeticEncoder {
    low: u64,
    high: u64,
    pending: u64,
    writer: BitWriter,
}

impl ArithmeticEncoder {
    fn with_capacity(cap: usize) -> Self {
        Self {
            low: 0,
            high: u64::MAX,
            pending: 0,
            writer: BitWriter::with_capacity(cap),
        }
    }

    #[inline]
    fn emit_bit_plus_follow(&mut self, bit: u8) {
        self.writer.write_bit(bit);
        let opp = bit ^ 1;
        while self.pending > 0 {
            self.writer.write_bit(opp);
            self.pending -= 1;
        }
    }

    #[inline]
    fn encode_bit(&mut self, bit: u8, p1: u32) {
        let range = (self.high as u128) - (self.low as u128) + 1;
        let delta = ((range * (p1 as u128)) >> PROB_BITS) as u64;
        let mid = self.low + delta - 1;
        if bit == 1 {
            self.high = mid;
        } else {
            self.low = mid + 1;
        }
        loop {
            if self.high < HALF {
                self.emit_bit_plus_follow(0);
                self.low <<= 1;
                self.high = (self.high << 1) | 1;
            } else if self.low >= HALF {
                self.emit_bit_plus_follow(1);
                self.low = (self.low - HALF) << 1;
                self.high = ((self.high - HALF) << 1) | 1;
            } else if self.low >= QUARTER && self.high < THREE_QUARTERS {
                self.pending += 1;
                self.low = (self.low - QUARTER) << 1;
                self.high = ((self.high - QUARTER) << 1) | 1;
            } else {
                break;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.pending += 1;
        if self.low < QUARTER {
            self.emit_bit_plus_follow(0);
        } else {
            self.emit_bit_plus_follow(1);
        }
        self.writer.finish()
    }
}

struct ArithmeticDecoder<'a> {
    low: u64,
    high: u64,
    value: u64,
    reader: BitReader<'a>,
}

impl<'a> ArithmeticDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut reader = BitReader::new(data);
        let mut value = 0u64;
        for _ in 0..64 {
            value = (value << 1) | reader.read_bit();
        }
        Self {
            low: 0,
            high: u64::MAX,
            value,
            reader,
        }
    }

    #[inline]
    fn decode_bit(&mut self, p1: u32) -> u8 {
        let range = (self.high as u128) - (self.low as u128) + 1;
        let delta = ((range * (p1 as u128)) >> PROB_BITS) as u64;
        let mid = self.low + delta - 1;
        let bit = if self.value <= mid {
            self.high = mid;
            1u8
        } else {
            self.low = mid + 1;
            0u8
        };
        loop {
            if self.high < HALF {
                self.low <<= 1;
                self.high = (self.high << 1) | 1;
                self.value = (self.value << 1) | self.reader.read_bit();
            } else if self.low >= HALF {
                self.low = (self.low - HALF) << 1;
                self.high = ((self.high - HALF) << 1) | 1;
                self.value = ((self.value - HALF) << 1) | self.reader.read_bit();
            } else if self.low >= QUARTER && self.high < THREE_QUARTERS {
                self.low = (self.low - QUARTER) << 1;
                self.high = ((self.high - QUARTER) << 1) | 1;
                self.value = ((self.value - QUARTER) << 1) | self.reader.read_bit();
            } else {
                break;
            }
        }
        bit
    }
}

// ============================================================================
// CHUNK COMPRESSOR / DECOMPRESSOR
// ============================================================================

struct CompressedChunk {
    flags: u8,
    orig_len: u32,
    crc: u32,
    payload: Vec<u8>,
}

fn entropy_encode_bytes(data: &[u8], model: &mut ContextModel, matcher: &mut MatchModel) -> Vec<u8> {
    model.reset();
    matcher.reset();
    let mut enc = ArithmeticEncoder::with_capacity(data.len() / 2 + 64);
    let mut history = [0u8; 8];

    for pos in 0..data.len() {
        let hashes = ContextModel::compute_hashes(&history);
        matcher.prepare_byte(data, pos);
        let byte = data[pos];
        let mut partial: u32 = 1;

        for bit_idx in (0..8).rev() {
            let bit = (byte >> bit_idx) & 1;
            let (base_p1, indices, tags) = model.mix_and_predict(&hashes, partial);
            let p1 = matcher.blend_prob(base_p1, bit_idx);
            enc.encode_bit(bit, p1);
            model.update(&indices, &tags, bit);
            matcher.notify_bit(bit_idx, bit);
            partial = (partial << 1) | (bit as u32);
        }

        matcher.finish_byte(data, pos);
        history.copy_within(1..8, 0);
        history[7] = byte;
    }

    enc.finish()
}

fn entropy_decode_bytes(
    payload: &[u8],
    out_len: usize,
    model: &mut ContextModel,
    matcher: &mut MatchModel,
) -> Vec<u8> {
    model.reset();
    matcher.reset();
    let mut dec = ArithmeticDecoder::new(payload);
    let mut out = Vec::with_capacity(out_len);
    let mut history = [0u8; 8];

    for pos in 0..out_len {
        let hashes = ContextModel::compute_hashes(&history);
        matcher.prepare_byte(&out, pos);
        let mut partial: u32 = 1;
        let mut byte = 0u8;

        for bit_idx in (0..8).rev() {
            let (base_p1, indices, tags) = model.mix_and_predict(&hashes, partial);
            let p1 = matcher.blend_prob(base_p1, bit_idx);
            let bit = dec.decode_bit(p1);
            model.update(&indices, &tags, bit);
            matcher.notify_bit(bit_idx, bit);
            partial = (partial << 1) | (bit as u32);
            byte = (byte << 1) | bit;
        }

        out.push(byte);
        matcher.finish_byte(&out, pos);
        history.copy_within(1..8, 0);
        history[7] = byte;
    }

    out
}

fn compress_chunk(raw: &[u8], model: &mut ContextModel, matcher: &mut MatchModel) -> CompressedChunk {
    let orig_len = raw.len() as u32;
    let crc = crc32(raw);

    if raw.len() < 32 {
        return CompressedChunk {
            flags: FLAG_STORE,
            orig_len,
            crc,
            payload: raw.to_vec(),
        };
    }

    let ent = shannon_entropy(raw);
    if ent >= HIGH_ENTROPY_THRESHOLD {
        // High-entropy bypass (already-compressed media, encrypted or random data)
        return CompressedChunk {
            flags: FLAG_STORE,
            orig_len,
            crc,
            payload: raw.to_vec(),
        };
    }

    // Choose adaptive pre-processor transform
    let (flags, transformed) = if is_text_like(raw) {
        let folded = text_fold_encode(raw);
        if folded.len() < raw.len() {
            (FLAG_TEXT_FOLD, folded)
        } else {
            (FLAG_STORE, raw.to_vec())
        }
    } else {
        let delta = delta_encode(raw);
        let delta_ent = shannon_entropy(&delta);
        if ent > 2.0 && delta_ent + 0.15 < ent {
            (FLAG_DELTA, delta)
        } else {
            (FLAG_STORE, raw.to_vec())
        }
    };

    // Compress transformed stream; store raw if arithmetic coder doesn't beat original size
    let coded = if flags == FLAG_TEXT_FOLD {
        // Prefix transformed length (u32 LE) so decoder knows exact folded stream size
        let mut p = Vec::with_capacity(4 + transformed.len() / 2 + 64);
        p.extend_from_slice(&(transformed.len() as u32).to_le_bytes());
        p.extend_from_slice(&entropy_encode_bytes(&transformed, model, matcher));
        p
    } else {
        entropy_encode_bytes(&transformed, model, matcher)
    };

    if coded.len() >= raw.len() {
        CompressedChunk {
            flags: FLAG_STORE,
            orig_len,
            crc,
            payload: raw.to_vec(),
        }
    } else {
        CompressedChunk {
            flags,
            orig_len,
            crc,
            payload: coded,
        }
    }
}

fn decompress_chunk(
    flags: u8,
    orig_len: usize,
    expected_crc: u32,
    payload: &[u8],
    model: &mut ContextModel,
    matcher: &mut MatchModel,
) -> io::Result<Vec<u8>> {
    let raw = match flags {
        FLAG_STORE => {
            if payload.len() != orig_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "STORE chunk length mismatch: expected {}, got {}",
                        orig_len,
                        payload.len()
                    ),
                ));
            }
            payload.to_vec()
        }
        FLAG_TEXT_FOLD => {
            if payload.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Truncated TextFold chunk header",
                ));
            }
            let folded_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            let folded = entropy_decode_bytes(&payload[4..], folded_len, model, matcher);
            text_fold_decode(&folded, orig_len).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("corrupted archive (CRC32 integrity failed before checksum): {}", e),
                )
            })?
        }
        FLAG_DELTA => {
            let delta = entropy_decode_bytes(payload, orig_len, model, matcher);
            delta_decode(&delta)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unknown chunk flag: {}", other),
            ));
        }
    };

    let actual_crc = crc32(&raw);
    if actual_crc != expected_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "CRC32 mismatch (corrupted archive): expected 0x{:08X}, got 0x{:08X}",
                expected_crc, actual_crc
            ),
        ));
    }

    Ok(raw)
}

// ============================================================================
// ZERO-DEPENDENCY RECURSIVE DIRECTORY VIRTUAL PACK STREAM
// ============================================================================

enum DirEntryItem {
    File { full_path: PathBuf, rel_path: String, size: u64 },
    EmptyDir { rel_path: String },
}

fn normalize_rel_path(base: &Path, path: &Path) -> io::Result<String> {
    let rel = path
        .strip_prefix(base)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(os) = comp {
            let s = os.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Non-UTF-8 path encountered")
            })?;
            parts.push(s);
        }
    }
    Ok(parts.join("/"))
}

fn sanitize_rel_path(raw: &str) -> io::Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid empty or NUL path in archive",
        ));
    }
    // Block Windows drive letters and leading slashes
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Blocked absolute path in archive: {}", raw),
        ));
    }
    let mut out = PathBuf::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains(':') {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Blocked unsafe path traversal in archive: {}", raw),
            ));
        }
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Path sanitized to empty: {}", raw),
        ));
    }
    Ok(out)
}

fn collect_dir_entries(base: &Path, cur: &Path, out: &mut Vec<DirEntryItem>) -> io::Result<usize> {
    let mut entries: Vec<_> = fs::read_dir(cur)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    let mut child_count = 0usize;

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        child_count += 1;
        if meta.is_dir() {
            let sub_children = collect_dir_entries(base, &path, out)?;
            if sub_children == 0 {
                let rel_path = normalize_rel_path(base, &path)?;
                out.push(DirEntryItem::EmptyDir { rel_path });
            }
        } else if meta.is_file() {
            let rel_path = normalize_rel_path(base, &path)?;
            out.push(DirEntryItem::File {
                full_path: path,
                rel_path,
                size: meta.len(),
            });
        }
    }
    Ok(child_count)
}

fn estimate_archive_stream_size(items: &[DirEntryItem]) -> u64 {
    let mut total = 1u64; // EndOfArchive byte
    for item in items {
        match item {
            DirEntryItem::File { rel_path, size, .. } => {
                total += 1 + 2 + (rel_path.len() as u64) + 8 + *size;
            }
            DirEntryItem::EmptyDir { rel_path } => {
                total += 1 + 2 + (rel_path.len() as u64);
            }
        }
    }
    total
}

/// Chunked writer that accumulates bytes from the virtual pack stream into CHUNK_SIZE blocks.
struct ChunkEmitter<'a> {
    buf: Vec<u8>,
    seq: usize,
    tx: &'a mpsc::SyncSender<(usize, Vec<u8>)>,
}

impl<'a> ChunkEmitter<'a> {
    fn new(tx: &'a mpsc::SyncSender<(usize, Vec<u8>)>) -> Self {
        Self {
            buf: Vec::with_capacity(CHUNK_SIZE),
            seq: 0,
            tx,
        }
    }

    fn push_bytes(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let space = CHUNK_SIZE - self.buf.len();
            let take = data.len().min(space);
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == CHUNK_SIZE {
                self.flush()?;
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK_SIZE));
            let seq = self.seq;
            self.seq += 1;
            self.tx
                .send((seq, chunk))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Worker channel closed"))?;
        }
        Ok(())
    }
}

fn stream_input_into_chunks(
    input_path: &Path,
    mode: u8,
    dir_items: Option<&[DirEntryItem]>,
    tx: mpsc::SyncSender<(usize, Vec<u8>)>,
) -> io::Result<u64> {
    let mut emitter = ChunkEmitter::new(&tx);
    let mut total_bytes = 0u64;
    let mut io_buf = vec![0u8; IO_BUF_SIZE];

    if mode == MODE_SINGLE_FILE {
        let mut f = BufReader::new(File::open(input_path)?);
        loop {
            let n = f.read(&mut io_buf)?;
            if n == 0 {
                break;
            }
            emitter.push_bytes(&io_buf[..n])?;
            total_bytes += n as u64;
        }
    } else if let Some(items) = dir_items {
        for item in items {
            match item {
                DirEntryItem::EmptyDir { rel_path } => {
                    let pb = rel_path.as_bytes();
                    if pb.len() > u16::MAX as usize {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("Path exceeds u16::MAX bytes: {}", rel_path),
                        ));
                    }
                    emitter.push_bytes(&[ENTRY_EMPTY_DIR])?;
                    emitter.push_bytes(&(pb.len() as u16).to_le_bytes())?;
                    emitter.push_bytes(pb)?;
                    total_bytes += 1 + 2 + pb.len() as u64;
                }
                DirEntryItem::File {
                    full_path,
                    rel_path,
                    size,
                } => {
                    let pb = rel_path.as_bytes();
                    if pb.len() > u16::MAX as usize {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("Path exceeds u16::MAX bytes: {}", rel_path),
                        ));
                    }
                    emitter.push_bytes(&[ENTRY_FILE])?;
                    emitter.push_bytes(&(pb.len() as u16).to_le_bytes())?;
                    emitter.push_bytes(pb)?;
                    emitter.push_bytes(&size.to_le_bytes())?;
                    total_bytes += 1 + 2 + pb.len() as u64 + 8;

                    let mut f = BufReader::new(File::open(full_path)?);
                    let mut written = 0u64;
                    loop {
                        let n = f.read(&mut io_buf)?;
                        if n == 0 {
                            break;
                        }
                        emitter.push_bytes(&io_buf[..n])?;
                        written += n as u64;
                        total_bytes += n as u64;
                    }
                    if written != *size {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("File changed size while archiving: {}", rel_path),
                        ));
                    }
                }
            }
        }
        emitter.push_bytes(&[ENTRY_END_OF_ARCHIVE])?;
        total_bytes += 1;
    }

    emitter.flush()?;
    Ok(total_bytes)
}

// ============================================================================
// PARALLEL COMPRESS / DECOMPRESS / LIST PIPELINES
// ============================================================================

fn detect_threads(override_threads: Option<usize>) -> usize {
    if let Some(t) = override_threads {
        return t.max(1);
    }
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1)
}

fn compress_path(input: &Path, output: &Path, threads: usize) -> io::Result<(u64, u64, u8, usize)> {
    let meta = fs::metadata(input)?;
    let (mode, dir_items, expected_total) = if meta.is_dir() {
        let mut items = Vec::new();
        collect_dir_entries(input, input, &mut items)?;
        let est = estimate_archive_stream_size(&items);
        (MODE_DIR_TREE, Some(items), est)
    } else {
        (MODE_SINGLE_FILE, None, meta.len())
    };

    let num_threads = threads.max(1);
    let mut out_file = BufWriter::with_capacity(IO_BUF_SIZE, File::create(output)?);

    // Write Global Header: [Magic 4B] [ArchiveMode 1B] [OriginalTotalBytes 8B]
    out_file.write_all(MAGIC)?;
    out_file.write_all(&[mode])?;
    out_file.write_all(&expected_total.to_le_bytes())?;
    let mut comp_total: u64 = 4 + 1 + 8;

    // Bounded channels to keep mobile RAM strictly capped (< 65 MB)
    let chan_cap = num_threads.min(2).max(1);
    let (job_tx, job_rx) = mpsc::sync_channel::<(usize, Vec<u8>)>(chan_cap);
    let (res_tx, res_rx) = mpsc::sync_channel::<(usize, CompressedChunk)>(chan_cap);
    let shared_rx = Arc::new(Mutex::new(job_rx));

    let mut handles = Vec::with_capacity(num_threads);
    for _ in 0..num_threads {
        let rx = Arc::clone(&shared_rx);
        let tx = res_tx.clone();
        handles.push(thread::spawn(move || {
            let mut model = ContextModel::new();
            let mut matcher = MatchModel::new();
            loop {
                let item = {
                    let guard = rx.lock().expect("job channel mutex poisoned");
                    guard.recv()
                };
                match item {
                    Ok((seq, raw)) => {
                        let comp = compress_chunk(&raw, &mut model, &mut matcher);
                        if tx.send((seq, comp)).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }));
    }
    drop(res_tx);

    // Producer thread streams file or virtual directory pack into chunks
    let input_owned = input.to_path_buf();
    let producer_res = thread::scope(|s| {
        let prod_handle = s.spawn(move || {
            stream_input_into_chunks(&input_owned, mode, dir_items.as_deref(), job_tx)
        });

        // Writer loop preserves exact ascending chunk sequence
        let mut next_seq = 0usize;
        let mut reorder: BTreeMap<usize, CompressedChunk> = BTreeMap::new();
        let mut chunks_written = 0usize;

        while let Ok((seq, chunk)) = res_rx.recv() {
            reorder.insert(seq, chunk);
            while let Some(c) = reorder.remove(&next_seq) {
                out_file.write_all(&[c.flags])?;
                out_file.write_all(&c.orig_len.to_le_bytes())?;
                out_file.write_all(&(c.payload.len() as u32).to_le_bytes())?;
                out_file.write_all(&c.crc.to_le_bytes())?;
                out_file.write_all(&c.payload)?;
                comp_total += 1 + 4 + 4 + 4 + (c.payload.len() as u64);
                next_seq += 1;
                chunks_written += 1;
            }
        }

        let streamed = prod_handle
            .join()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Producer thread panicked"))??;

        Ok::<(u64, usize), io::Error>((streamed, chunks_written))
    });

    for h in handles {
        let _ = h.join();
    }

    let (actual_orig_bytes, chunk_count) = producer_res?;
    if actual_orig_bytes != expected_total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Streamed byte count mismatch with header estimate",
        ));
    }

    // End-of-Stream Marker
    out_file.write_all(&[EOS_MARKER])?;
    out_file.flush()?;
    comp_total += 1;

    Ok((actual_orig_bytes, comp_total, mode, chunk_count))
}

fn read_archive_header<R: Read>(reader: &mut R) -> io::Result<(u8, u64)> {
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid archive magic (expected IFC9)",
        ));
    }
    let mut mode_b = [0u8; 1];
    reader.read_exact(&mut mode_b)?;
    let mut total_b = [0u8; 8];
    reader.read_exact(&mut total_b)?;
    Ok((mode_b[0], u64::from_le_bytes(total_b)))
}

struct ChunkStreamDecoder<'a, R: Read> {
    reader: &'a mut R,
    model: ContextModel,
    matcher: MatchModel,
    cur_buf: Vec<u8>,
    cur_pos: usize,
    done: bool,
    chunks_read: usize,
}

impl<'a, R: Read> ChunkStreamDecoder<'a, R> {
    fn new(reader: &'a mut R) -> Self {
        Self {
            reader,
            model: ContextModel::new(),
            matcher: MatchModel::new(),
            cur_buf: Vec::new(),
            cur_pos: 0,
            done: false,
            chunks_read: 0,
        }
    }

    fn load_next_chunk(&mut self) -> io::Result<bool> {
        let mut tag = [0u8; 1];
        self.reader.read_exact(&mut tag)?;
        if tag[0] == EOS_MARKER {
            self.done = true;
            return Ok(false);
        }
        let flags = tag[0];
        let mut hdr = [0u8; 12];
        self.reader.read_exact(&mut hdr)?;
        let orig_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let comp_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let expected_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

        let mut payload = vec![0u8; comp_len];
        self.reader.read_exact(&mut payload)?;

        self.cur_buf = decompress_chunk(
            flags,
            orig_len,
            expected_crc,
            &payload,
            &mut self.model,
            &mut self.matcher,
        )?;
        self.cur_pos = 0;
        self.chunks_read += 1;
        Ok(true)
    }

    fn read_exact_bytes(&mut self, mut dst: &mut [u8]) -> io::Result<()> {
        while !dst.is_empty() {
            if self.cur_pos >= self.cur_buf.len() {
                if self.done || !self.load_next_chunk()? {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Unexpected end of archive stream",
                    ));
                }
            }
            let avail = self.cur_buf.len() - self.cur_pos;
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.cur_buf[self.cur_pos..self.cur_pos + take]);
            self.cur_pos += take;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    fn copy_bytes_to<W: Write>(&mut self, mut remaining: u64, out: &mut W) -> io::Result<()> {
        while remaining > 0 {
            if self.cur_pos >= self.cur_buf.len() {
                if self.done || !self.load_next_chunk()? {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Unexpected end of archive stream while extracting file",
                    ));
                }
            }
            let avail = (self.cur_buf.len() - self.cur_pos) as u64;
            let take = avail.min(remaining) as usize;
            out.write_all(&self.cur_buf[self.cur_pos..self.cur_pos + take])?;
            self.cur_pos += take;
            remaining -= take as u64;
        }
        Ok(())
    }

    fn skip_bytes(&mut self, mut remaining: u64) -> io::Result<()> {
        while remaining > 0 {
            if self.cur_pos >= self.cur_buf.len() {
                if self.done || !self.load_next_chunk()? {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Unexpected end of archive stream while skipping file",
                    ));
                }
            }
            let avail = (self.cur_buf.len() - self.cur_pos) as u64;
            let take = avail.min(remaining) as usize;
            self.cur_pos += take;
            remaining -= take as u64;
        }
        Ok(())
    }

    fn finish_eos(&mut self) -> io::Result<()> {
        if self.cur_pos < self.cur_buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Trailing unexpected bytes inside final archive chunk",
            ));
        }
        if !self.done {
            let has_more = self.load_next_chunk()?;
            if has_more {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Unexpected extra chunk after end-of-archive",
                ));
            }
        }
        Ok(())
    }
}

fn decompress_path(input: &Path, output: &Path) -> io::Result<(u64, u8, usize)> {
    let mut reader = BufReader::with_capacity(IO_BUF_SIZE, File::open(input)?);
    let (mode, expected_total) = read_archive_header(&mut reader)?;
    let mut stream = ChunkStreamDecoder::new(&mut reader);
    let mut extracted_files = 0usize;

    match mode {
        MODE_SINGLE_FILE => {
            if let Some(parent) = output.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let mut out = BufWriter::with_capacity(IO_BUF_SIZE, File::create(output)?);
            stream.copy_bytes_to(expected_total, &mut out)?;
            out.flush()?;
            stream.finish_eos()?;
            extracted_files = 1;
        }
        MODE_DIR_TREE => {
            fs::create_dir_all(output)?;
            let mut entry_type = [0u8; 1];
            loop {
                stream.read_exact_bytes(&mut entry_type)?;
                match entry_type[0] {
                    ENTRY_END_OF_ARCHIVE => {
                        stream.finish_eos()?;
                        break;
                    }
                    ENTRY_EMPTY_DIR => {
                        let mut len_b = [0u8; 2];
                        stream.read_exact_bytes(&mut len_b)?;
                        let path_len = u16::from_le_bytes(len_b) as usize;
                        let mut pb = vec![0u8; path_len];
                        stream.read_exact_bytes(&mut pb)?;
                        let rel_str = String::from_utf8(pb).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "Invalid UTF-8 dir path")
                        })?;
                        let safe_rel = sanitize_rel_path(&rel_str)?;
                        fs::create_dir_all(output.join(safe_rel))?;
                    }
                    ENTRY_FILE => {
                        let mut len_b = [0u8; 2];
                        stream.read_exact_bytes(&mut len_b)?;
                        let path_len = u16::from_le_bytes(len_b) as usize;
                        let mut pb = vec![0u8; path_len];
                        stream.read_exact_bytes(&mut pb)?;
                        let rel_str = String::from_utf8(pb).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "Invalid UTF-8 file path")
                        })?;
                        let safe_rel = sanitize_rel_path(&rel_str)?;
                        let mut size_b = [0u8; 8];
                        stream.read_exact_bytes(&mut size_b)?;
                        let file_size = u64::from_le_bytes(size_b);

                        let target = output.join(safe_rel);
                        if let Some(parent) = target.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        let mut out = BufWriter::with_capacity(IO_BUF_SIZE, File::create(&target)?);
                        stream.copy_bytes_to(file_size, &mut out)?;
                        out.flush()?;
                        extracted_files += 1;
                    }
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("Unknown archive entry type: {}", other),
                        ));
                    }
                }
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unknown archive mode: {}", other),
            ));
        }
    }

    Ok((expected_total, mode, extracted_files))
}

fn list_archive(input: &Path) -> io::Result<()> {
    let mut reader = BufReader::with_capacity(IO_BUF_SIZE, File::open(input)?);
    let (mode, expected_total) = read_archive_header(&mut reader)?;
    let mut stream = ChunkStreamDecoder::new(&mut reader);
    let comp_size = fs::metadata(input)?.len();

    println!(
        "Archive: {} ({} bytes compressed, {} bytes stream, mode: {})",
        input.display(),
        comp_size,
        expected_total,
        if mode == MODE_DIR_TREE {
            "DirectoryTree"
        } else {
            "SingleFile"
        }
    );

    if mode == MODE_SINGLE_FILE {
        stream.skip_bytes(expected_total)?;
        stream.finish_eos()?;
        println!("  [FILE] {:>12} bytes  (single-file payload)", expected_total);
        return Ok(());
    }

    let mut file_count = 0usize;
    let mut dir_count = 0usize;
    let mut total_payload = 0u64;
    let mut entry_type = [0u8; 1];

    loop {
        stream.read_exact_bytes(&mut entry_type)?;
        match entry_type[0] {
            ENTRY_END_OF_ARCHIVE => {
                stream.finish_eos()?;
                break;
            }
            ENTRY_EMPTY_DIR => {
                let mut len_b = [0u8; 2];
                stream.read_exact_bytes(&mut len_b)?;
                let path_len = u16::from_le_bytes(len_b) as usize;
                let mut pb = vec![0u8; path_len];
                stream.read_exact_bytes(&mut pb)?;
                let rel_str = String::from_utf8(pb).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid UTF-8 dir path")
                })?;
                let _ = sanitize_rel_path(&rel_str)?;
                println!("  [DIR]  {:>12}        {}/", "-", rel_str);
                dir_count += 1;
            }
            ENTRY_FILE => {
                let mut len_b = [0u8; 2];
                stream.read_exact_bytes(&mut len_b)?;
                let path_len = u16::from_le_bytes(len_b) as usize;
                let mut pb = vec![0u8; path_len];
                stream.read_exact_bytes(&mut pb)?;
                let rel_str = String::from_utf8(pb).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid UTF-8 file path")
                })?;
                let _ = sanitize_rel_path(&rel_str)?;
                let mut size_b = [0u8; 8];
                stream.read_exact_bytes(&mut size_b)?;
                let file_size = u64::from_le_bytes(size_b);
                stream.skip_bytes(file_size)?;
                println!("  [FILE] {:>12} bytes  {}", file_size, rel_str);
                file_count += 1;
                total_payload += file_size;
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unknown archive entry type: {}", other),
                ));
            }
        }
    }

    println!(
        "Total: {} files ({} bytes), {} empty dirs",
        file_count, total_payload, dir_count
    );
    Ok(())
}

// ============================================================================
// BENCHMARK HELPER & CLI
// ============================================================================

fn verify_dirs_equal(a: &Path, b: &Path) -> io::Result<()> {
    let mut items_a = Vec::new();
    let mut items_b = Vec::new();
    collect_dir_entries(a, a, &mut items_a)?;
    collect_dir_entries(b, b, &mut items_b)?;
    if items_a.len() != items_b.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Benchmark verification failed: entry count mismatch",
        ));
    }
    for (ia, ib) in items_a.iter().zip(items_b.iter()) {
        match (ia, ib) {
            (
                DirEntryItem::EmptyDir { rel_path: pa },
                DirEntryItem::EmptyDir { rel_path: pb },
            ) if pa == pb => {}
            (
                DirEntryItem::File {
                    full_path: fa,
                    rel_path: pa,
                    size: sa,
                },
                DirEntryItem::File {
                    full_path: fb,
                    rel_path: pb,
                    size: sb,
                },
            ) if pa == pb && sa == sb => {
                if fs::read(fa)? != fs::read(fb)? {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Benchmark byte mismatch in {}", pa),
                    ));
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Benchmark verification failed: entry structure mismatch",
                ));
            }
        }
    }
    Ok(())
}

fn benchmark_path(input: &Path, threads: usize) -> io::Result<()> {
    let pid = std::process::id();
    let tmp_dir = env::temp_dir().join(format!("ifc_bench_{}", pid));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)?;
    let archive = tmp_dir.join("bench.ifc");
    let restore = tmp_dir.join("restore");

    let t0 = Instant::now();
    let (orig_bytes, comp_bytes, mode, chunks) = compress_path(input, &archive, threads)?;
    let c_secs = t0.elapsed().as_secs_f64().max(1e-6);

    let t1 = Instant::now();
    let (dec_bytes, _, _) = decompress_path(&archive, &restore)?;
    let d_secs = t1.elapsed().as_secs_f64().max(1e-6);

    if dec_bytes != orig_bytes {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Benchmark verification failed: size mismatch",
        ));
    }

    if mode == MODE_DIR_TREE {
        verify_dirs_equal(input, &restore)?;
    } else if fs::read(input)? != fs::read(&restore)? {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Benchmark verification failed: byte mismatch",
        ));
    }

    let _ = fs::remove_dir_all(&tmp_dir);

    let mb = (orig_bytes as f64) / (1024.0 * 1024.0);
    let ratio = if orig_bytes > 0 {
        (comp_bytes as f64) * 100.0 / (orig_bytes as f64)
    } else {
        100.0
    };
    let bpb = if orig_bytes > 0 {
        (comp_bytes as f64) * 8.0 / (orig_bytes as f64)
    } else {
        0.0
    };

    println!("IFC9 Benchmark PASSED (bit-exact verified)");
    println!("  Threads        : {}", threads);
    println!("  Chunks         : {}", chunks);
    println!("  Original Size  : {} bytes ({:.3} MB)", orig_bytes, mb);
    println!("  Compressed Size: {} bytes", comp_bytes);
    println!("  Ratio          : {:.2}% ({:.3} bits/byte)", ratio, bpb);
    println!("  Compress Speed : {:.2} MB/s ({:.3} s)", mb / c_secs, c_secs);
    println!("  Decomp Speed   : {:.2} MB/s ({:.3} s)", mb / d_secs, d_secs);
    Ok(())
}

fn print_usage() {
    eprintln!("ifc-grandmaster (IFC9) — Zero-Dependency Multi-Threaded Compression & Archiving Engine");
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  ifc c <input_file_or_folder> <output.ifc> [--threads N]");
    eprintln!("  ifc d <input.ifc> <output_file_or_folder>");
    eprintln!("  ifc l <input.ifc>");
    eprintln!("  ifc b <input_file_or_folder> [--threads N]");
}

fn parse_threads_flag(args: &[String]) -> io::Result<Option<usize>> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--threads" {
            if i + 1 >= args.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Missing value after --threads",
                ));
            }
            let n = args[i + 1].parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "Invalid integer for --threads")
            })?;
            return Ok(Some(n.max(1)));
        }
        i += 1;
    }
    Ok(None)
}

fn run() -> io::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        print_usage();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Insufficient arguments",
        ));
    }

    let cmd = args[1].as_str();
    match cmd {
        "c" => {
            if args.len() < 4 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Missing <output.ifc>",
                ));
            }
            let threads = detect_threads(parse_threads_flag(&args[4..])?);
            let input = Path::new(&args[2]);
            let output = Path::new(&args[3]);
            let start = Instant::now();
            let (orig, comp, mode, chunks) = compress_path(input, output, threads)?;
            let elapsed = start.elapsed().as_secs_f64().max(1e-6);
            let ratio = if orig > 0 {
                (comp as f64) * 100.0 / (orig as f64)
            } else {
                100.0
            };
            println!(
                "Compressed {} -> {} ({} mode, {} chunks, {} threads): {} -> {} bytes ({:.2}%, {:.2} MB/s)",
                input.display(),
                output.display(),
                if mode == MODE_DIR_TREE { "dir" } else { "file" },
                chunks,
                threads,
                orig,
                comp,
                ratio,
                (orig as f64) / (1024.0 * 1024.0) / elapsed
            );
            Ok(())
        }
        "d" => {
            if args.len() < 4 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Missing <output_file_or_folder>",
                ));
            }
            let input = Path::new(&args[2]);
            let output = Path::new(&args[3]);
            let start = Instant::now();
            let (bytes, mode, files) = decompress_path(input, output)?;
            let elapsed = start.elapsed().as_secs_f64().max(1e-6);
            println!(
                "Decompressed {} -> {} ({} mode, {} file(s), {} bytes verified, {:.2} MB/s)",
                input.display(),
                output.display(),
                if mode == MODE_DIR_TREE { "dir" } else { "file" },
                files,
                bytes,
                (bytes as f64) / (1024.0 * 1024.0) / elapsed
            );
            Ok(())
        }
        "l" => list_archive(Path::new(&args[2])),
        "b" => {
            let threads = detect_threads(parse_threads_flag(&args[3..])?);
            benchmark_path(Path::new(&args[2]), threads)
        }
        _ => {
            print_usage();
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Unknown command: {}", cmd),
            ))
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}
