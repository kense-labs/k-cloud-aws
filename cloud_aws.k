namespace cloud_aws;

import std;
import .internal.cloud_aws_core;

struct SigV4Result {
    ok:            bool      = false,
    rc:            i64       = 0,
    scope:         u8[..63]  = "",
    signature:     u8[..64]  = "",
    authorization: u8[..255] = "",
}

inline fn aws_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; }
    if rc == 1 { return "invalid_http_method_or_uri"; }
    if rc == 2 { return "invalid_amz_timestamp"; }
    if rc == 3 { return "missing_aws_credentials_or_scope"; }
    return "unknown_error";
}

fn sign_request(
    method:     const u8[:],
    uri:        const u8[:],
    host:       const u8[:],
    amz_date:   const u8[:],
    region:     const u8[:],
    service:    const u8[:],
    access_key: const u8[:],
    secret_key: const u8[:],
    payload:    const u8[:],
) -> SigV4Result {
    if !cloud_aws_core::valid_method(method) || uri.len == 0 || uri[0] != 47 || host.len == 0 {
        return SigV4Result { ok: false, rc: 1, .. };
    }
    if !cloud_aws_core::is_amz_date(amz_date) {
        return SigV4Result { ok: false, rc: 2, .. };
    }
    if region.len == 0 || service.len == 0 || access_key.len == 0 || secret_key.len == 0 {
        return SigV4Result { ok: false, rc: 3, .. };
    }
    let date_stamp = amz_date[0..8];
    var scope_buf: u8[>..] = [];
    scope_buf.append(date_stamp);
    scope_buf.push(47);
    scope_buf.append(region);
    scope_buf.push(47);
    scope_buf.append(service);
    scope_buf.append("/aws4_request");

    var pay_dig: u8[32] = [0; 32];
    cloud_aws_core::sha256(payload, pay_dig);
    var pay_hex: u8[>..] = [];
    cloud_aws_core::to_hex64(pay_dig[..], pay_hex);

    var creq: u8[>..] = [];
    creq.append(method); creq.push(10);
    creq.append(uri); creq.push(10);
    creq.push(10); // empty canonical query
    creq.append("host:"); creq.append(host); creq.push(10);
    creq.append("x-amz-date:"); creq.append(amz_date); creq.push(10);
    creq.push(10);
    creq.append("host;x-amz-date"); creq.push(10);
    creq.append(pay_hex[..]);

    var creq_dig: u8[32] = [0; 32];
    cloud_aws_core::sha256(creq[..], creq_dig);
    var creq_hex: u8[>..] = [];
    cloud_aws_core::to_hex64(creq_dig[..], creq_hex);

    var sts: u8[>..] = [];
    sts.append("AWS4-HMAC-SHA256\n");
    sts.append(amz_date); sts.push(10);
    sts.append(scope_buf[..]); sts.push(10);
    sts.append(creq_hex[..]);

    var k_secret: u8[>..] = [];
    k_secret.append("AWS4");
    k_secret.append(secret_key);
    var k_date:  u8[32] = [0; 32];
    var k_reg:   u8[32] = [0; 32];
    var k_svc:   u8[32] = [0; 32];
    var k_sign:  u8[32] = [0; 32];
    var sig_dig: u8[32] = [0; 32];
    cloud_aws_core::hmac_sha256(k_secret[..], date_stamp, k_date);
    cloud_aws_core::hmac_sha256(k_date[..], region, k_reg);
    cloud_aws_core::hmac_sha256(k_reg[..], service, k_svc);
    cloud_aws_core::hmac_sha256(k_svc[..], "aws4_request", k_sign);
    cloud_aws_core::hmac_sha256(k_sign[..], sts[..], sig_dig);

    var sig_hex: u8[>..] = [];
    cloud_aws_core::to_hex64(sig_dig[..], sig_hex);

    var auth: u8[>..] = [];
    auth.append("AWS4-HMAC-SHA256 Credential=");
    auth.append(access_key);
    auth.push(47);
    auth.append(scope_buf[..]);
    auth.append(", SignedHeaders=host;x-amz-date, Signature=");
    auth.append(sig_hex[..]);

    var out = SigV4Result { ok: true, rc: 0, .. };
    out.scope = scope_buf[..];
    out.signature = sig_hex[..];
    out.authorization = auth[..];
    return out;
}
