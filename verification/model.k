import std;
import cloud_aws from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    var idx: i64 = 0;
    for mi in 0..3 {
        for di in 0..3 {
            for si in 0..2 {
                for ui in 0..2 {
                    let meth = if mi == 0 { "GET" } else if mi == 1 { "PUT" } else { "TRACE" };
                    let dt = if di == 0 { "20261220T080000Z" } else if di == 1 { "20261220" } else { "" };
                    let sk = if si == 1 { "secret" } else { "" };
                    let uri = if ui == 1 { "/bucket/k" } else { "relative" };
                    let exp = mi < 2 && di == 0 && si == 1 && ui == 1;
                    let r = cloud_aws::sign_request(meth, uri, "s3.amazonaws.com", dt, "us-east-1", "s3", "AK1", sk, "hi");
                    let post = if exp {
                        r.rc == 0 && r.signature.len == 64 && r.scope[..] == "20261220/us-east-1/s3/aws4_request" && starts_with(r.authorization[..], "AWS4-HMAC-SHA256 Credential=AK1/")
                    } else {
                        r.rc > 0 && r.signature.len == 0
                    };
                    law(idx, exp, r.ok, post);
                    idx += 1;
                }
            }
        }
    }
}
