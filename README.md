# 🛡️ kr-pii-scanner

**한국형 개인정보(PII)·시크릿 스캐너 — 체크섬으로 검증하고, 원문은 절대 남기지 않습니다.**
A zero-dependency PII & secret scanner for Korean codebases, logs and config files.

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit&logoColor=white)](.pre-commit-hooks.yaml)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-tkheo-FFDD00?logo=buymeacoffee&logoColor=black)](https://www.buymeacoffee.com/tkheo)

> **🇰🇷 30초 요약**
> `pipx install git+https://github.com/tkheo/kr-pii-scanner` → `kr-pii-scan .`
> 주민등록번호·외국인등록번호·사업자등록번호·여권번호·카드번호·계좌번호·휴대폰 번호와 하드코딩된 시크릿을 찾아 **마스킹된 값**으로 보고합니다.
> 모든 탐지는 체크섬·생년월일·발급사 BIN·문맥 키워드로 검증하기 때문에 일반 숫자열을 개인정보로 오인하지 않습니다.
> 출력·JSON·로그 어디에도 원문은 남지 않습니다. 외부 라이브러리 0개, Python 3.10+.

---

## Why kr-pii-scanner?

Gitleaks, TruffleHog, detect-secrets 같은 글로벌 도구는 API 키와 클라우드 자격증명 탐지에는 뛰어나지만, 한국 서비스에서 실제로 새는 값은 모양이 다릅니다. 접속 로그 한 줄에 찍힌 주민등록번호, 테스트 픽스처에 박힌 사업자등록번호, CS 엑셀에 섞여 들어간 카드번호처럼요. 이런 형식은 일반 시크릿 규칙이 모르거나, 너무 헐겁게 잡아서 결국 팀이 규칙을 꺼 버리게 됩니다.

kr-pii-scanner는 한국형 PII를 **검증 가능한 형식**으로 다룹니다.

- **주민등록번호는 체크섬이 있습니다.** 생년월일 유효성 + 구/신 체크섬을 통과한 값만 보고하므로, 무작위 13자리 숫자의 약 90%가 첫 단계에서 걸러집니다.
- **사업자등록번호도 가중치 체크섬**이 있습니다. `000-00-00000` 같은 값은 명시적으로 제외합니다.
- **카드번호는 Luhn + 발급사 BIN**을 함께 확인합니다.
- **여권번호·계좌번호처럼 체크섬이 없는 값**은 `여권`·`계좌`·`passport`·`account` 같은 문맥 키워드로 제한합니다. 구형 여권번호와 계좌번호는 키워드가 없으면 보고하지 않고, 신형 여권번호는 키워드가 없으면 `medium`으로 낮춥니다. 추측하지 않습니다.
- **출력은 언제나 마스킹**입니다. 스캐너가 2차 유출 경로가 되지 않도록, 값·문맥·JSON 전부에서 원문을 지웁니다.

| 기능 | 일반 시크릿 스캐너 | kr-pii-scanner |
| --- | :---: | :---: |
| 주민등록번호 (체크섬 검증) | — | ✅ |
| 외국인등록번호 (+2 체크섬) | — | ✅ |
| 사업자등록번호 (가중치 체크섬) | — | ✅ |
| 여권번호 (신형/구형, 문맥 게이트) | — | ✅ |
| 카드번호 (Luhn + BIN) | △ | ✅ |
| 계좌번호 (문맥 게이트) | — | ✅ |
| 한국 휴대폰 번호 | △ | ✅ |
| DB 접속 문자열 / URL 자격증명 | ✅ | ✅ |
| 하드코딩된 시크릿·클라우드 키 | ✅ | ✅ |
| **출력 자동 마스킹** | △ | ✅ |
| 런타임 의존성 0개 | △ | ✅ |

<sub>△ = 도구·설정에 따라 다름. 일반 시크릿 스캐너 열은 각 프로젝트의 기본 규칙셋을 기준으로 한 비교이며, 세부 동작은 해당 문서를 확인하세요.</sub>

---

## Quick start (30 seconds)

```bash
# 1) install — 런타임 의존성 없음
pipx install git+https://github.com/tkheo/kr-pii-scanner
#   or: pip install git+https://github.com/tkheo/kr-pii-scanner

# 2) scan
kr-pii-scan .

# 3) 데모 파일로 먼저 확인해 보기 (모두 가상의 값)
kr-pii-scan examples/sample.log
```

설치 없이 소스에서 바로:

```bash
git clone https://github.com/tkheo/kr-pii-scanner
cd kr-pii-scanner
PYTHONPATH=src python3 -m kr_pii_scanner .
```

```text
$ kr-pii-scan .

kr-pii-scanner 0.1.0
Scanned 42 files (3 skipped) in 0.08s

CRITICAL 주민등록번호 (rrn)
  app/logs/access.log:118:64  900101-1******  [high]
      2026-12-13 09:12:01 INFO  login  user=kim minsoo  rrn=900101-1******
CRITICAL 카드번호 (card-number)
  app/logs/pay.log:44:31  **** **** **** 1111  [high]
      2026-12-13 09:12:05 INFO  pay  card=**** **** **** 1111 amount=4900
HIGH     사업자등록번호 (brn)
  fixtures/vendor.json:7:18  214-**-*****  [high]

Found 3 findings in 3 files.
All matched values are masked — raw PII and secrets are never printed.
```

`--fail-on-found`를 붙이면 발견 시 exit code `1`을 반환합니다. CI와 pre-commit이 이 코드를 봅니다.

---

## What it detects (19 rules)

| Rule ID | 항목 | 검증 방법 | 마스킹 예시 |
| --- | --- | --- | --- |
| `rrn` | 주민등록번호 | 생년월일 유효성 + 구/신 체크섬 (실패 시 문맥 키워드) | `900101-1******` |
| `foreigner-id` | 외국인등록번호 | 성별코드 5–8 + 외국인용 체크섬(+2) | `900101-5******` |
| `brn` | 사업자등록번호 | 10자리 가중치 체크섬 (구분자 또는 키워드 필요) | `214-**-*****` |
| `card-number` | 신용/체크카드 | Luhn + 발급사 BIN | `**** **** **** 1111` |
| `card-number-amex` | Amex | Luhn + 34/37 | `**** ****** *0005` |
| `passport` | 여권번호 (신형) | `M·S·R·G·D` + 8자리, 문맥 키워드 시 high | `M1*****78` |
| `passport-legacy` | 여권번호 (구형) | 8자리 + `여권`/`passport` 키워드 필수 | `******78` |
| `account-number` | 계좌번호 | `계좌`·`입금`·`account` 키워드 + 형식 검증 | `***-***-**6789` |
| `mobile-phone` | 휴대폰 번호 | `010/011/016/017/018/019` | `010-****-5432` |
| `db-connection-string` | DB 접속 문자열 | 자격증명(`user:pass@`) 포함 DSN | `postgresql://admin:***@db.internal/app` |
| `url-credentials` | URL 내 자격증명 | `https://<user>:<password>@host` 형태 | `https://bob:***@example.com/path` |
| `secret-assignment` | 하드코딩된 시크릿 | `password`·`api_key`·`token` 등 대입 + 플레이스홀더 제외 | `password = "hunt****…"` |
| `aws-access-key-id` | AWS 액세스 키 ID | `AKIA`·`ASIA` 등 + 16자리 | `AKIA****************` |
| `aws-secret-access-key` | AWS 시크릿 키 | 40자리 + 키 이름 | `****************************************` |
| `google-api-key` | Google API 키 | `AIza` + 35자리 | `AIza****************…` |
| `github-token` | GitHub 토큰 | `ghp_`·`gho_`·`github_pat_` | `ghp_************…` |
| `slack-token` | Slack 토큰 | `xoxb-`·`xoxp-` 등 | `xoxb-***********…` |
| `stripe-key` | Stripe 키 | `sk_live_`·`rk_live_` 등 | `sk_live_********` |
| `private-key` | 개인키 블록 | PEM 헤더 | `[REDACTED]` |

전체 목록과 설명은 `kr-pii-scan --list-rules`로 확인할 수 있습니다.

### Confidence levels

| Level | 의미 | 예 |
| --- | --- | --- |
| `high` | 값 자체가 검증됨 | 체크섬 통과 + `6-7`/`3-2-5` 구분자, Luhn+BIN 통과 카드, 공급자 토큰 접두사 |
| `medium` | 강한 형식, 또는 형식 + 문맥 키워드 | `010-…` 휴대폰, 키워드 옆 계좌번호, 체크섬 실패 + `주민등록번호` 키워드 |
| `low` | 체크섬은 맞지만 구분자·키워드가 없음 (기본 숨김) | `9001011234568`처럼 하이픈 없는 13자리, 하이픈 없는 사업자번호 |

기본 임계값은 `medium`입니다. 하이픈 없이 저장된 DB 덤프·CSV처럼 구분자가 없는 데이터를 훑을 때는 `--min-confidence low`를 쓰세요. 대신 밀리초 타임스탬프·주문번호처럼 우연히 체크섬을 통과한 숫자도 함께 나올 수 있습니다.

---

## Usage

```bash
kr-pii-scan [PATH ...] [options]
```

| Option | 설명 |
| --- | --- |
| `PATH ...` | 파일 또는 디렉터리 (여러 개, 기본값 `.`) |
| `-f, --format {text,json}` | 출력 형식 (기본 `text`) |
| `--fail-on-found` | 발견 시 exit code `1` (CI·pre-commit용) |
| `--min-confidence {high,medium,low}` | 보고 최소 신뢰도 (기본 `medium`) |
| `--exclude GLOB` | 추가 제외 글롭 (반복 지정 가능) |
| `--no-ignore-file` | `.piiignore` 무시 |
| `--max-file-size BYTES` | 이 크기보다 큰 파일 건너뜀 (기본 5 MiB) |
| `--follow-symlinks` | 심볼릭 링크 따라가기 |
| `--no-color` | 색상 끄기 (`NO_COLOR` 환경변수도 지원) |
| `-q, --quiet` | 요약 한 줄만 출력 |
| `--list-rules` | 규칙 목록 출력 |
| `--version` | 버전 출력 |

**Exit codes**

| Code | 의미 |
| --- | --- |
| `0` | 문제 없음 (또는 `--fail-on-found` 없이 발견) |
| `1` | 발견 + `--fail-on-found` |
| `2` | 잘못된 경로 등 실행 오류 |

기본적으로 `.git`, `node_modules`, `__pycache__`, `.venv`, `dist`, `build` 등은 건너뛰고, 바이너리 파일과 큰 파일은 자동 제외합니다. UTF-8이 아니면 CP949(EUC-KR)로도 읽습니다.

---

## CI: GitHub Actions

이 저장소의 [`.github/workflows/pii-scan.yml`](.github/workflows/pii-scan.yml)을 그대로 복사해 쓰면 됩니다.

```yaml
name: PII & Secret Scan
on: [push, pull_request]

permissions:
  contents: read

jobs:
  kr-pii-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -e .
      - run: kr-pii-scan . --fail-on-found
```

JSON 리포트가 필요하면 `kr-pii-scan . --format json > kr-pii-report.json`으로 저장해 아티팩트로 올리세요. 리포트에도 원문은 없습니다.

## pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/tkheo/kr-pii-scanner
    rev: v0.1.0
    hooks:
      - id: kr-pii-scan
```

```bash
pre-commit install
pre-commit run --all-files
```

커밋되는 파일만 검사하며, 발견 시 커밋을 막습니다.

---

## `.piiignore`

`.gitignore`와 같은 방식으로 동작합니다 (주석 `#`, `!` 재포함, `*`·`**`·`?` 글롭, 디렉터리는 끝 `/`).

```gitignore
# 생성물·의존성
dist/
node_modules/

# 더미 값이 가득한 픽스처
tests/fixtures/**
!tests/fixtures/README.md

# 문서에 일부러 넣은 예시
docs/rrn-example.md
```

한 줄만 예외로 두고 싶으면 해당 줄 끝에 `# pii-scan: ignore`를 붙이면 됩니다.

```python
sample = "900101-1234568"  # pii-scan: ignore
```

---

## How it works

1. **파일 순회** — 재귀 탐색, 제외 디렉터리·글롭·`.piiignore`, 바이너리/대용량 스킵.
2. **디코딩** — UTF-8(BOM 포함) → CP949 → 대체 문자 순으로 시도.
3. **규칙 적용** — 파일마다 규칙별 정규식 1회 패스, 후보마다 체크섬·날짜·BIN·문맥 검증. 겹치는 탐지는 상위 규칙 하나만 남깁니다.
4. **마스킹** — 값은 규칙별 마스커를 거친 뒤에만 문자열이 됩니다. 같은 줄의 다른 민감값도 문맥 문구에서 함께 마스킹합니다.
5. **보고** — text 또는 JSON, 요약과 exit code.

설계 원칙:

- **원문은 출력 경로에 존재하지 않습니다.** text, JSON, 문맥, 요약 어디에도 원본 값이 들어가지 않습니다.
- **네트워크를 쓰지 않습니다.** 코드가 밖으로 나가지 않습니다.
- **런타임 의존성이 0개입니다.** `pip install` 후 오프라인에서도 동작합니다.
- **결정적입니다.** 같은 입력이면 같은 결과, 같은 exit code.

---

## Limitations

- 이름·이메일·주소·차량번호는 아직 탐지하지 않습니다 (로드맵).
- 여권번호와 계좌번호는 체크섬이 없어 문맥 키워드에 의존합니다. 구형 여권번호·계좌번호는 키워드가 없는 줄을 놓칠 수 있습니다.
- 압축·암호화 파일, 바이너리 내부 문자열은 검사하지 않습니다.
- `low` 임계값에서는 구분자 없는 10·13자리 숫자 중 체크섬을 우연히 통과한 값(타임스탬프·주문번호)이 섞일 수 있습니다.
- 법적 컴플라이언스(개인정보보호법 등)를 대체하지 않습니다. 여러 방어 계층 중 하나로 쓰세요.

## Roadmap

- [ ] 이메일·한국 이름·주소·차량번호 규칙
- [ ] SARIF 출력 (GitHub Code Scanning 연동)
- [ ] 베이스라인 파일 (기존 발견 무시)
- [ ] 은행별 계좌번호 형식 사전
- [ ] Git 히스토리 스캔 모드

## FAQ

**코드가 어디로 전송되나요?** 어디로도 전송되지 않습니다. 전부 로컬에서 실행됩니다.

**CI가 느려지지 않나요?** 순수 Python 규칙별 단일 패스이고 바이너리·대용량 파일은 건너뜁니다. 수 MB 규모 저장소면 수 초 안에 끝납니다(측정 기준 약 2 MB/s).

**오탐이 두렵습니다.** 체크섬 검증이 기본이고, 검증이 불가능한 항목은 문맥 키워드로 제한했습니다. 그래도 오탐이 있으면 `--exclude`, `.piiignore`, `# pii-scan: ignore`로 좁히세요.

**결과를 자동으로 고쳐 주나요?** 아닙니다. 탐지만 합니다. 수정은 사람이 판단해야 합니다.

---

## Contributing

이슈와 PR을 환영합니다. 새 규칙을 추가할 때는 **검증 함수와 마스커를 함께** 넣고, 오탐 방지 테스트를 꼭 붙여 주세요.

```bash
python3 -m unittest discover -s tests -v
```

## Support / Donate

이 도구가 도움이 되었다면:

- ☕ **Buy Me a Coffee** — [buymeacoffee.com/tkheo](https://www.buymeacoffee.com/tkheo)
- 💖 **GitHub Sponsors** — [github.com/sponsors/tkheo](https://github.com/sponsors/tkheo)
- ⭐ 저장소에 **Star**, 팀·커뮤니티에 공유

후원은 규칙 추가와 유지보수에 쓰입니다. 후원 없이도 모든 기능은 MIT 라이선스로 자유롭게 쓸 수 있습니다.

## License

[MIT](LICENSE) © 2026 tkheo
