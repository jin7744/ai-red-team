# ai-red-team (공격 AI)

AI가 서버를 공격합니다. 방어 AI와 함께 진화하는 **AI IPS 프로젝트**의 공격 파트.

## 프로젝트 구조
```
ai-red-team/
├── ai_attacker.py      # 공격 AI 핵심 엔진
├── scanners/           # 정찰 모듈
├── exploits/           # 공격 모듈
├── evasion/            # 탐지 회피
└── strategies/         # 공격 전략
```

## 진화 로드맵
| 시즌 | 버전 | 수준 | 능력 |
|------|------|------|------|
| S1 | v0.1~0.4 | 스크립트 키디 | 도구 실행 (hydra, nmap, gobuster) |
| S2 | v1.0~1.4 | 중급 해커 | 공격 체이닝, 자동 선택 |
| S3 | v2.0~2.4 | APT 그룹 | 탐지 회피, IP 로테이션 |
| S4 | v3.0~3.4 | AI 공격자 | LLM 기반 자율 공격 |

## 영상
- [S1E1 공격편 - AI 해커가 SSH를 뚫는 데 걸린 시간](https://youtube.com/watch?v=hhcdsx2rPuU)

## 관련 프로젝트
- [ai-blue-shield](https://github.com/jin7744/ai-blue-shield) — 방어 AI
- [ai-security-arena](https://github.com/jin7744/ai-security-arena) — Red vs Blue 대결

## 주의사항
이 프로젝트는 **교육 및 허가된 테스트 목적**으로만 사용하세요.
모든 공격은 본인 소유 서버에서만 수행되었습니다.
허가 없이 타인의 시스템에 사용하는 것은 불법입니다.

## 라이선스
MIT
