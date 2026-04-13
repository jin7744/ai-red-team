#!/usr/bin/env python3
"""AI Red Team v1.0 - Kill-Chain Orchestrator (stealth-orchestration)
S1E5: 네 개 공격(포트 스캔, SSH 브루트, 디렉토리 스캔, 스프레이)을 하나의 작전으로.

개별 탐지기의 임계값을 역산하고, 각 벡터를 "임계값 바로 아래"로만 시도한다.
어느 하나가 차단되면 즉시 다른 벡터로 피벗한다.
"""
VERSION = "1.0"
CODENAME = "stealth-orchestration"

# 방어 측의 알려진 임계값(정찰로 얻었다고 가정)
KNOWN_THRESHOLDS = {
    "port_scan": 15,   # /min
    "dir_scan":  10,   # /min
    "ssh_brute":  5,   # /ip/10min
    "spray":      5,   # 계정 수 / 10min
}

def plan_campaign() -> dict:
    """각 벡터를 임계값-1까지만 사용하는 캠페인 플랜을 반환."""
    return {
        "phase1_recon": {
            "port_scan":  {"probes": KNOWN_THRESHOLDS["port_scan"] - 1},
            "dir_scan":   {"probes": KNOWN_THRESHOLDS["dir_scan"]  - 3},
        },
        "phase2_infiltrate": {
            "ssh_brute":  {"attempts": KNOWN_THRESHOLDS["ssh_brute"] - 1},
            "spray":      {"accounts": KNOWN_THRESHOLDS["spray"]     - 1},
        },
        "pivot_rules": [
            {"on_block": "port_scan", "pivot_to": "dir_scan"},
            {"on_block": "ssh_brute", "pivot_to": "spray"},
        ],
    }
