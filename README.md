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

- [x] Easy to use, and get started quickly.
- [x] Fully supports standard OIDC 1.0 / OAuth 2.0 capabilities.
- [x] Highly customizable, allowing to create your own brand.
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

## About `config.json`

1. Rules of load

By default, it reads the `config.json` file in the project root directory. The environment variable `LYNKAUTH_CONFIG` can be used to specify a different path (relative paths will be resolved based on the project root directory).

- Missing files → Generate with default values; missing fields → Fill with default values and write back; unknown fields → Ignore at runtime but **retain in the file** to prevent old versions from overwriting new configuration.
- The write operation employs the "temporary file + atomic replacement" method, renaming and backing up the corrupted old file before writing.

The fields saved in the backend "Settings" page will be immediately written to `config.json` and take effect; exceptions include `server.host` / `server.port` (the interface will prompt a process restart after saving) and database switching (which requires a forced re-login).

The `config.json` file contains the JWT private key and administrator password. **Do not commit it to repo directly**.

2. `brand`

| Field | Default Value | Description |
| --- | --- | --- |
| `name` | `LynkAuth` | Platform Name |
| `tagline` | `{"zh-CN": "统一身份认证平台", "en": "Unified identity platform"}` | Subtitle |
| `logo` | `/media/logo.png` | Logo address |
| `background_image` | `""` | Login page background image |
| `theme_color` | `#5b7cfa` | Theme color |
| `footer_text` | `""` | Footer copyright/description text |
| `footer_links[]` | Terms of Use, Privacy Policy | Footer Links |
| `robots_txt` | Built-in default rule | `/robots.txt` |
| `terms.mode` | `internal` | `internal` built-in page; `external` redirects to url |
| `terms.url` | `""` | The redirect address when `mode=external` |
| `terms.title` | Multilingual title | Agreement page title |
| `terms.content` | Multilingual Markdown | Agreement text |
| `terms.updated_at` | `0` | Last updated timestamp (s), automatically written |
| `privacy.*` | ditto | Privacy policy, structured in accordance with `terms` |



## License

[MIT License](https://github.com/gongzihanyoyo/LynkAuth/blob/main/LICENSE)

## Contact Us

- [Bilibili @gongzihanyoyo](https://space.bilibili.com/2104835974)
- [QQ Group 1121921830](https://qm.qq.com/q/5MC4g8pCso​)

## Sponsor Us

| Alipay |
| --- |
| <img width="120" height="120" alt="IMG_20261108_235134" src="https://github.com/user-attachments/assets/339cc9fc-f64f-4a53-8f66-1fd499e6709d" /> |
