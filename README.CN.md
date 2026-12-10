<div align="center">

<img width="100" height="100" alt="logo" src="https://github.com/user-attachments/assets/3b6faa48-430b-4a94-90b8-6db1daa37778" />

# LynkAuth

自托管的 OIDC / OAuth2.0 统一身份认证平台

<a href="https://github.com/gongzihanyoyo/LynkAuth/blob/main/LICENSE"><img src="https://img.shields.io/github/license/gongzihanyoyo/LynkAuth" alt="MIT License" /></a>
<a href="https://github.com/gongzihanyoyo/LynkAuth/releases"><img src="https://img.shields.io/github/release/gongzihanyoyo/LynkAuth" alt="Latest" /></a>

by [**Jitaimei Studio**](https://www.jitaimei.top)

[English](https://github.com/gongzihanyoyo/LynkAuth/blob/main/README.md) | **简体中文**

</div>

## 特点

- [x] 简洁清爽，轻松上手。
- [x] 无需构建，极速启动。
- [x] 丰富配置，任君调整。
- [x] 完整 OIDC1.0 / OAuth2.0 标准协议支持。
- [x] 充足国际化接口，服务全球用户。
- [x] 人机验证、动态令牌、通行密钥、邮件、MCP 等。


## 快速开始

- 快速体验

```bash
docker run -d --name lynkauth -p 2501:2501 gongzihanyoyo/lynkauth:latest
```

- Docker Compose

```docker compose
services:
  lynkauth:
    image: gongzihanyoyo/lynkauth:latest
    container_name: lynkauth
    restart: unless-stopped
    ports:
      - "2501:2501"
    environment:
      LYNKAUTH_CONFIG: /app/conf/config.json
      LYNKAUTH_HOST: 0.0.0.0
      LYNKAUTH_PORT: "2501"
      TZ: Asia/Shanghai
    volumes:
      # conf/ holds config.json (and nothing else is required).
      - ./conf:/app/conf
      # data/ holds SQLite, uploads, the IP database and backups.
      - ./data:/app/data
    healthcheck:
      test:
        [
          "CMD",
          "python",
          "-c",
          "import os,urllib.request; port=os.environ.get('LYNKAUTH_PORT','2501'); urllib.request.urlopen('http://127.0.0.1:'+port+'/api/public/health', timeout=3)",
        ]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 20s
```

## 从源码启动

| 项目 | 版本 |
| --- | --- |
| Python | ≥3.10 |
| MySQL | (可选) ≥5.7 / ≥8.0 |
| Redis | (可选) ≥2.8 |

```bash
# 下载源代码
git clone https://github.com/gongzihanyoyo/LynkAuth

# (可选) 创建并进入一个虚拟环境
python -m venv .venv

.venv\Scripts\activate # (Windows)
source .venv/bin/activate # (macOS/Linux)

# 安装依赖
pip install -r requirements.txt

# 启动
python main.py

```

然后访问 <http://127.0.0.1:2501> 登录管理员账号即可开始配置。

## 文档

Comming Soon

## 许可证

[MIT License](https://github.com/gongzihanyoyo/LynkAuth/blob/main/LICENSE)

## 联系我们

- [B站 @gongzihanyoyo](https://space.bilibili.com/2104835974)
- [QQ用户群 1121921830](https://qm.qq.com/q/5MC4g8pCso)

## 赞助我们

| 支付宝 |
| --- |
| <img width="120" height="120" alt="IMG_20261108_235134" src="https://github.com/user-attachments/assets/339cc9fc-f64f-4a53-8f66-1fd499e6709d" /> |