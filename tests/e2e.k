import std;
import cloud_aws from "..";

fn main() {
    let r1 = cloud_aws::sign_request(
        "GET",
        "/",
        "s3.us-east-1.amazonaws.com",
        "20261220T080000Z",
        "us-east-1",
        "s3",
        "AKIAEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "",
    );
    assert(r1.ok && r1.rc == 0);
    assert(r1.scope[..] == "20261220/us-east-1/s3/aws4_request");
    assert(r1.signature.len == 64);
    assert(starts_with(r1.authorization[..], "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261220/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature="));

    // Deterministic replay check
    let r2 = cloud_aws::sign_request(
        "GET", "/", "s3.us-east-1.amazonaws.com", "20261220T080000Z",
        "us-east-1", "s3", "AKIAEXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "",
    );
    assert(r2.ok && r2.signature[..] == r1.signature[..]);

    let bad = cloud_aws::sign_request(
        "GET", "/", "s3.amazonaws.com", "2026-12-20",
        "us-east-1", "s3", "AK", "SK", "",
    );
    assert(!bad.ok && bad.rc == 2);
    assert(cloud_aws::aws_diagnostic(bad.rc) == "invalid_amz_timestamp");
    assert(cloud_aws::aws_diagnostic(3) == "missing_aws_credentials_or_scope");
    assert(cloud_aws::aws_diagnostic(99) == "unknown_error");
    let e1 = cloud_aws::sign_request("PATCH", "/", "s3.amazonaws.com", "20261220T080000Z", "us-east-1", "s3", "AK", "SK", "");
    assert(!e1.ok && e1.rc == 1);
    let e3 = cloud_aws::sign_request("GET", "/", "s3.amazonaws.com", "20261220T080000Z", "", "s3", "AK", "SK", "");
    assert(!e3.ok && e3.rc == 3);
    let r_long = cloud_aws::sign_request(
        "GET", "/", "s3.us-east-1.amazonaws.com", "20261220T080000Z",
        "us-east-1", "s3", "AKIAEXAMPLE",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "hello",
    );
    assert(r_long.ok && r_long.signature.len == 64);
    print("E2E OK");
}
