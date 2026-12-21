namespace cloud_aws_core;

import std;

inline fn _k_at(b: const u8[:], i: i64) -> u8 {
    return if i >= 0 && i < b.len { b[i] } else { 0 };
}
inline fn rotr32(x: i64, n: i64) -> i64 {
    let v = x & 4294967295;
    return ((v >> n) | ((v << (32 - n)) & 4294967295)) & 4294967295;
}

inline fn sha256(msg: const u8[:], out: u8[32]&) {
    let k: i64[64] = [
        1116352408, 1899447441, 3049323471, 3921009573, 961987163, 1508970993, 2453635748, 2870763221,
        3624381080, 310598401, 607225278, 1426881987, 1925078388, 2162078206, 2614888103, 3248222580,
        3835390401, 4022224774, 264347078, 604807628, 770255983, 1249150122, 1555081692, 1996064986,
        2554220882, 2821834349, 2952996808, 3210313671, 3336571891, 3584528711, 113926993, 338241895,
        666307205, 773529912, 1294757372, 1396182291, 1695183700, 1986661051, 2177026350, 2456956037,
        2730485921, 2820302411, 3259730800, 3345764771, 3516065817, 3600352804, 4094571909, 275423344,
        430227734, 506948616, 659060556, 883997877, 958139571, 1322822218, 1537002063, 1747873779,
        1955562222, 2024104815, 2227730452, 2361852424, 2428436474, 2756734187, 3204031479, 3329325298,
    ];
    var h: i64[8] = [
        1779033703, 3144134277, 1013904242, 2773480762,
        1359893119, 2600822924, 528734635, 1541459225,
    ];
    var buf: u8[>..] = [];
    buf.append(msg);
    buf.push(128);
    while (buf.len % 64) != 56 {
        buf.push(0);
    }
    let bit_len = msg.len * 8;
    for s in 0..8 {
        let sh = (7 - s) * 8;
        buf.push(((bit_len >> sh) & 255) as u8);
    }
    var w:   i64[64] = [0; 64];
    var off: i64     = 0;
    while off < buf.len {
        for i in 0..16 {
            let p = off + i * 4;
            w[(i) & 63] = ((_k_at(buf[..], p) as i64) << 24) | ((_k_at(buf[..], p + 1) as i64) << 16) | ((_k_at(buf[..], p + 2) as i64) << 8) | _k_at(buf[..], p + 3);
        }
        for i in 16..64 {
            let s0 = rotr32(w[(i - 15) & 63], 7) ^ rotr32(w[(i - 15) & 63], 18) ^ ((w[(i - 15) & 63] & 4294967295) >> 3);
            let s1 = rotr32(w[(i - 2) & 63], 17) ^ rotr32(w[(i - 2) & 63], 19) ^ ((w[(i - 2) & 63] & 4294967295) >> 10);
            w[(i) & 63] = (w[(i - 16) & 63] + s0 + w[(i - 7) & 63] + s1) & 4294967295;
        }
        var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
        var e = h[4]; var f = h[5]; var g = h[6]; var hv = h[7];
        for i in 0..64 {
            let S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            let ch = (e & f) ^ (((~e) & 4294967295) & g);
            let t1 = (hv + S1 + ch + k[(i) & 63] + w[(i) & 63]) & 4294967295;
            let S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = (S0 + maj) & 4294967295;
            hv = g; g = f; f = e; e = (d + t1) & 4294967295;
            d = c; c = b; b = a; a = (t1 + t2) & 4294967295;
        }
        h[0] = (h[0] + a) & 4294967295; h[1] = (h[1] + b) & 4294967295;
        h[2] = (h[2] + c) & 4294967295; h[3] = (h[3] + d) & 4294967295;
        h[4] = (h[4] + e) & 4294967295; h[5] = (h[5] + f) & 4294967295;
        h[6] = (h[6] + g) & 4294967295; h[7] = (h[7] + hv) & 4294967295;
        off += 64;
    }
    for i in 0..8 {
        out[(i * 4) & 31] = ((h[(i) & 7] >> 24) & 255) as u8;
        out[(i * 4 + 1) & 31] = ((h[(i) & 7] >> 16) & 255) as u8;
        out[(i * 4 + 2) & 31] = ((h[(i) & 7] >> 8) & 255) as u8;
        out[(i * 4 + 3) & 31] = (h[(i) & 7] & 255) as u8;
    }
}

inline fn hmac_sha256(key: const u8[:], msg: const u8[:], out: u8[32]&) {
    var kblock: u8[64] = [0; 64];
    if key.len > 64 {
        var kh: u8[32] = [0; 32];
        sha256(key, kh);
        for i in 0..32 { kblock[i] = kh[i]; }
    } else {
        for i in 0..key.len { kblock[i] = key[i]; }
    }
    var inner: u8[>..] = [];
    for i in 0..64 { inner.push(((kblock[i] as i64) ^ 54) as u8); }
    inner.append(msg);
    var ih: u8[32] = [0; 32];
    sha256(inner[..], ih);
    var outer: u8[>..] = [];
    for i in 0..64 { outer.push(((kblock[i] as i64) ^ 92) as u8); }
    for i in 0..32 { outer.push(ih[i]); }
    sha256(outer[..], out);
}

inline fn hex_nibble(v: i64) -> u8 {
    return (if v < 10 { 48 + v } else { 87 + v }) as u8;
}

inline fn to_hex64(dig: const u8[:], out: u8[>..]&) {
    out.clear();
    for i in 0..32 {
        let b = dig[i] as i64;
        out.push(hex_nibble((b >> 4) & 15));
        out.push(hex_nibble(b & 15));
    }
}

inline fn valid_method(m: const u8[:]) -> bool {
    return m == "GET" || m == "PUT" || m == "POST" || m == "DELETE" || m == "HEAD";
}

inline fn is_amz_date(d: const u8[:]) -> bool {
    if d.len != 16 || d[8] != 84 || d[15] != 90 { return false; }
    for i in 0..16 {
        if i == 8 || i == 15 { continue; }
        if d[i] < 48 || d[i] > 57 { return false; }
    }
    return true;
}
