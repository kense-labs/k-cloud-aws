# k-cloud-aws

K0987 · 云请求签名适配 · **v0.1.1** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

纯 K AWS Signature Version 4（SigV4）请求签名器，完整实现 FIPS 180-4 SHA-256、RFC 2104 HMAC-SHA256、规范请求拼接、四级派生密钥链与 Authorization 签发。

## 架构与安装

根门面 [`cloud_aws.k`](cloud_aws.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import cloud_aws;`：

```sh
k add kense-labs/k-cloud-aws --version "^0.1.1"
k lock
k audit
```

## 本地验证与版本演进

[实现](cloud_aws.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：覆盖合法方法/URI/ISO8601 时间戳/区域/服务/密钥与非法方法、非法时间格式、相对路径及空凭据共 32 组 SigV4 签名校验。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
