<div align="center">

<img width="100" height="100" alt="logo" src="https://github.com/user-attachments/assets/3b6faa48-430b-4a94-90b8-6db1daa37778" />

# LynkAuth

A self-hosted unified OIDC / OAuth2.0 platform.


<a href="https://github.com/gongzihanyoyo/LynkAuth/blob/main/LICENSE"><img src="https://img.shields.io/github/license/gongzihanyoyo/LynkAuth" alt="MIT License" /></a>
<a href="https://github.com/gongzihanyoyo/LynkAuth/releases"><img src="https://img.shields.io/github/release/gongzihanyoyo/LynkAuth" alt="Latest" /></a>

by [**Jitaimei Studio**](https://www.jitaimei.top)

**English** | [简体中文](https://github.com/gongzihanyoyo/LynkAuth/blob/main/README.CN.md)

</div>

## Features

- [x] UI is clean, and easy to use.
- [x] No build needed, start up in seconds.
- [x] Rich configurations, customize to your heart's content.
- [x] Fully supports standard OIDC 1.0 / OAuth 2.0 capabilities.
- [x] i18n support, enabling to serve the world.
- [x] CAPTCHA, TOTP, Passkeys, Email, MCP, etc.

…

## Quick Start

- Fast launch

```bash
docker run -d --name lynkauth -p 2501:2501 gongzihanyoyo/lynkauth:v0.1.26111701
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

## Start From Source Code

| Requirements | Versions |
| --- | --- |
| Python | ≥3.10 |
| MySQL | (Optional) ≥5.7 / ≥8.0 |
| Redis | (Optional) ≥2.8 |

```bash
# Download the source code
git clone https://github.com/gongzihanyoyo/LynkAuth

# (Optional) Create and activate a venv
python -m venv .venv

.venv\Scripts\activate # (Windows)
source .venv/bin/activate # (macOS/Linux)

# Install dependencies
pip install -r requirements.txt

# Run main.py
python main.py

```

Then visit <http://127.0.0.1:2501> (Default).

## Documentations

comming soon

## License

[MIT License](https://github.com/gongzihanyoyo/LynkAuth/blob/main/LICENSE)

## Contact Us

- [Bilibili @gongzihanyoyo](https://space.bilibili.com/2104835974)
- [QQ Group 1121921830](https://qm.qq.com/q/5MC4g8pCso​)

## Sponsor Us

| Alipay |
| --- |
| <img width="120" height="120" alt="IMG_20261108_235134" src="https://github.com/user-attachments/assets/339cc9fc-f64f-4a53-8f66-1fd499e6709d" /> |
