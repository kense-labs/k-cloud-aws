# 有限域契约验证

- 实现提交 `fc1226266e04353798d05b765cbe181bdfdd15f1`，工具 `k v0.8.5 (runtime 05df1a2ae2ee)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为纯 K AWS Signature Version 4（SigV4）请求签名器，完整实现 FIPS 180-4 SHA-256、RFC 2104 HMAC-SHA256、规范请求拼接、四级派生密钥链与 Authorization 签发。
- [独立判据及枚举](model.k) 生成 36 个观察值，期望为真的有 2 个，为假的有 34 个。
- 输入边界为覆盖合法方法/URI/ISO8601 时间戳/区域/服务/密钥与非法方法、非法时间格式、相对路径及空凭据共 32 组 SigV4 签名校验。
- 契约文件 SHA-256 为 `39c835cacbca782a06aec986b30998427352a9aa2bc6714ce4053a04c9396df6`。

## 结果

```text
states: 71 generated, 36 distinct, 0 left on queue, depth 2
actions (times enabled): Done=35 Evaluate=35
VERDICT: PASS
states: 73 generated, 37 distinct, 0 left on queue, depth 2
actions (times enabled): Done=36 Evaluate=36
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if !cloud_aws_core::is_amz_date(amz_date) {` 改为 `    if amz_date.len == 0 {` 后，第 7 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
