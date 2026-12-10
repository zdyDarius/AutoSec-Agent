// 靶场演示用配置：故意硬编码凭据，供 AutoSec-Agent 静态审计发现。
// 真实项目请使用环境变量或密钥管理服务。
const JWT_SECRET = 'autosec-demo-jwt-secret-9f8a7b6c5d4e3f21';
// 以下为明显无效的演示用假值，仅用于验证密钥扫描规则，不是真实凭据
const AWS_ACCESS_KEY_ID = 'NOT_A_REAL_AWS_ACCESS_KEY_ID_0000';
const AWS_SECRET_ACCESS_KEY = 'NOT_A_REAL_AWS_SECRET_ACCESS_KEY_000000';

module.exports = { JWT_SECRET, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY };
