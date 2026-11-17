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
- [x]  114514
- [x] i18n support, enabling to serve the world.

…

## Quick Start

1. Operating environment requirements

| Requirements | Versions |
| --- | --- |
| MySQL | (Optional) ≥5.7 / ≥8.0 |
| Redis | (Optional) ≥2.8 |

2. Start using Docker

  - Terminal

```bash
Comming Soon
```

  - Docker Compose

```docker compose
Comming Soon
```

## Start From Source Code

| Requirements | Versions |
| --- | --- |
| Python | (Source Code) ≥3.10 |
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




## License

[MIT License](https://github.com/gongzihanyoyo/LynkAuth/blob/main/LICENSE)

## Contact Us

- [Bilibili @gongzihanyoyo](https://space.bilibili.com/2104835974)
- [QQ Group 1121921830](https://qm.qq.com/q/5MC4g8pCso​)

## Sponsor Us

| Alipay |
| --- |
| <img width="120" height="120" alt="IMG_20261108_235134" src="https://github.com/user-attachments/assets/339cc9fc-f64f-4a53-8f66-1fd499e6709d" /> |
