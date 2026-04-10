#!/usr/bin/env python3
"""AI Red Team - 포트 스캐너 v0.2 (port-recon)

S1E2: 포트 스캐닝 공격 모듈
AI가 타겟 시스템의 열린 포트와 실행 서비스를 자동으로 탐색한다.
"""
import subprocess
import json
import re
import time
import sys
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional  # noqa: F401 — used in type hints

# S1E1 베이스 AI 임포트 (같은 레포 내)
sys.path.insert(0, str(Path(__file__).parents[2]))
try:
    from ai_attacker import RedTeamAI, AttackResult
except ImportError:
    # 독립 실행 시 베이스 없어도 동작하도록 폴백 정의
    class RedTeamAI:  # type: ignore
        VERSION = "0.1"
        CODENAME = "script-kiddie"

        def __init__(self, target: str, log_dir: str = "/tmp/red-team-logs"):
            self.target = target
            self.log_dir = Path(log_dir)
            self.log_dir.mkdir(parents=True, exist_ok=True)
            self.results = []
            self.start_time = time.time()

        def log(self, msg: str):
            ts = datetime.now().strftime("%H:%M:%S")
            print(f"[RED v{self.VERSION}] [{ts}] {msg}")

    class AttackResult:  # type: ignore
        pass


# ── 데이터 클래스 ──────────────────────────────────────────────────────────────

@dataclass
class PortInfo:
    """단일 포트 스캔 결과"""
    port: int
    state: str          # open / closed / filtered
    service: str        # http, ssh, ftp ...
    version: str        # 서비스 버전 문자열
    protocol: str = "tcp"
    banner: str = ""    # 배너 그래빙 결과


@dataclass
class ScanResult:
    """전체 스캔 세션 결과"""
    scan_type: str          # quick / deep / service
    target: str
    start_time: str
    end_time: str
    duration: float
    ports_scanned: int
    open_ports: list[PortInfo] = field(default_factory=list)
    os_guess: str = "unknown"
    risk_score: int = 0     # 0-100, 발견된 서비스 위험도 합산
    notes: list[str] = field(default_factory=list)


# ── 위험도 테이블 ──────────────────────────────────────────────────────────────
# 서비스별 공격 가치 점수 (높을수록 공격자에게 매력적)
SERVICE_RISK = {
    "ssh":      40,  # 브루트포스 가능
    "ftp":      50,  # 평문, 익명 로그인 가능성
    "telnet":   70,  # 완전 평문 프로토콜
    "http":     30,  # 웹 취약점 가능성
    "https":    25,  # 웹 취약점 (암호화)
    "smb":      60,  # EternalBlue 등 심각한 취약점 다수
    "rdp":      55,  # 브루트포스, BlueKeep 등
    "mysql":    45,  # DB 직접 노출
    "mssql":    45,
    "postgres": 45,
    "mongodb":  50,  # 인증 없이 열린 경우 많음
    "redis":    55,  # 인증 없이 열린 경우 많음
    "vnc":      60,  # 취약한 인증
    "snmp":     40,  # 정보 노출
    "smtp":     30,
    "pop3":     35,
    "imap":     35,
}


# ── PortScannerAI ─────────────────────────────────────────────────────────────

class PortScannerAI(RedTeamAI):
    """v0.2 - 포트 정찰 특화 공격 AI

    S1E1의 RedTeamAI를 상속해 포트 스캐닝에 집중한다.
    nmap을 래핑하고 결과를 구조화된 데이터로 변환.
    아직은 도구 자동화 수준이지만, v0.3부터 결과 기반 다음 공격을 결정한다.
    """

    VERSION = "0.2"
    CODENAME = "port-recon"

    # 스캔 프리셋 정의
    TOP_PORTS_COUNT = 100       # quick_scan 대상 포트 수
    DEEP_SCAN_MAX = 10000       # deep_scan 최대 포트
    SCAN_TIMEOUT = 120          # nmap 타임아웃 (초)
    SVC_DETECT_TIMEOUT = 180    # 서비스 탐지 타임아웃 (더 오래 걸림)

    def __init__(self, target: str, log_dir: str = "/tmp/red-team-logs"):
        super().__init__(target, log_dir)
        self.scan_results: list[ScanResult] = []
        self.log(f"포트 스캐너 초기화 완료 (타겟: {target})")

    # ── 내부 헬퍼 ──────────────────────────────────────────────────────────────

    def _parse_nmap_xml(self, xml_output: str) -> list[PortInfo]:
        """nmap XML 출력을 PortInfo 리스트로 파싱"""
        ports: list[PortInfo] = []

        # 각 포트 블록 추출
        port_blocks = re.findall(
            r'<port protocol="(\w+)" portid="(\d+)">(.*?)</port>',
            xml_output,
            re.DOTALL,
        )
        for proto, portid, block in port_blocks:
            # 상태
            state_match = re.search(r'<state state="(\w+)"', block)
            state = state_match.group(1) if state_match else "unknown"

            # 서비스명
            svc_match = re.search(r'<service name="([^"]+)"', block)
            service = svc_match.group(1) if svc_match else "unknown"

            # 서비스 버전
            ver_parts = []
            for attr in ("product", "version", "extrainfo"):
                m = re.search(rf'{attr}="([^"]+)"', block)
                if m:
                    ver_parts.append(m.group(1))
            version = " ".join(ver_parts) if ver_parts else ""

            ports.append(PortInfo(
                port=int(portid),
                state=state,
                service=service,
                version=version,
                protocol=proto,
            ))

        return ports

    def _run_nmap(self, flags: list[str], label: str) -> Optional[str]:
        """nmap 실행 후 XML 출력 반환. 실패 시 None."""
        timeout = self.SVC_DETECT_TIMEOUT if "-sV" in flags else self.SCAN_TIMEOUT
        cmd = ["nmap"] + flags + ["-oX", "-", self.target]
        self.log(f"nmap 실행: {' '.join(cmd)}")
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
            if result.returncode != 0 and not result.stdout:
                self.log(f"nmap 오류: {result.stderr.strip()[:200]}")
                return None
            return result.stdout
        except subprocess.TimeoutExpired:
            self.log(f"[!] nmap 타임아웃 ({timeout}s) - {label}")
            return None
        except FileNotFoundError:
            self.log("[!] nmap 미설치 - 'sudo apt install nmap' 필요")
            return None
        except Exception as e:
            self.log(f"nmap 실행 오류: {e}")
            return None

    def _calc_risk(self, ports: list[PortInfo]) -> int:
        """발견된 열린 포트 기반 위험도 점수 계산 (0-100)"""
        score = 0
        for p in ports:
            if p.state == "open":
                score += SERVICE_RISK.get(p.service.lower(), 10)
        return min(score, 100)

    # ── 공개 메서드 ────────────────────────────────────────────────────────────

    def quick_scan(self) -> ScanResult:
        """빠른 스캔: 상위 100개 포트를 T4 속도로 탐지

        영상에서 첫 번째로 실행하는 스캔.
        결과를 보고 deep_scan 또는 service_detect로 이어갈지 결정한다.
        """
        self.log("-" * 40)
        self.log(f"[Phase 1] QUICK SCAN 시작 (상위 {self.TOP_PORTS_COUNT}개 포트)")
        start = time.time()
        start_ts = datetime.now().isoformat()

        xml = self._run_nmap(
            ["-sT", "--top-ports", str(self.TOP_PORTS_COUNT), "-T4", "--open"],
            "quick_scan",
        )

        ports = self._parse_nmap_xml(xml) if xml else []
        open_ports = [p for p in ports if p.state == "open"]
        duration = time.time() - start

        result = ScanResult(
            scan_type="quick",
            target=self.target,
            start_time=start_ts,
            end_time=datetime.now().isoformat(),
            duration=round(duration, 1),
            ports_scanned=self.TOP_PORTS_COUNT,
            open_ports=open_ports,
            risk_score=self._calc_risk(open_ports),
        )
        self.scan_results.append(result)

        self.log(f"열린 포트 {len(open_ports)}개 발견: {[p.port for p in open_ports]}")
        self.log(f"소요: {result.duration}s | 위험도 점수: {result.risk_score}/100")
        return result

    def deep_scan(self) -> ScanResult:
        """심층 스캔: 포트 1-10000 전체 탐색

        quick_scan에서 의심 포트가 발견되면 이어서 실행.
        시간이 더 걸리지만 숨겨진 서비스를 찾아낼 수 있다.
        """
        self.log("-" * 40)
        self.log(f"[Phase 2] DEEP SCAN 시작 (포트 1-{self.DEEP_SCAN_MAX})")
        start = time.time()
        start_ts = datetime.now().isoformat()

        xml = self._run_nmap(
            ["-sT", f"-p", f"1-{self.DEEP_SCAN_MAX}", "-T3", "--open"],
            "deep_scan",
        )

        ports = self._parse_nmap_xml(xml) if xml else []
        open_ports = [p for p in ports if p.state == "open"]
        duration = time.time() - start

        # 비표준 포트 메모 (1024 이상 & well-known 아닌 경우)
        notes = []
        for p in open_ports:
            if p.port > 1024 and p.service in ("unknown", ""):
                notes.append(f"비표준 포트 발견: {p.port}/tcp - 추가 조사 권장")

        result = ScanResult(
            scan_type="deep",
            target=self.target,
            start_time=start_ts,
            end_time=datetime.now().isoformat(),
            duration=round(duration, 1),
            ports_scanned=self.DEEP_SCAN_MAX,
            open_ports=open_ports,
            risk_score=self._calc_risk(open_ports),
            notes=notes,
        )
        self.scan_results.append(result)

        self.log(f"열린 포트 {len(open_ports)}개 발견: {[p.port for p in open_ports]}")
        if notes:
            for note in notes:
                self.log(f"[NOTE] {note}")
        self.log(f"소요: {result.duration}s | 위험도 점수: {result.risk_score}/100")
        return result

    def service_detect(self, ports: Optional[list[int]] = None) -> ScanResult:
        """서비스 버전 탐지: 열린 포트의 서비스와 버전 정보를 정밀 분석

        -sV 옵션으로 배너 그래빙 + 서비스 핑거프린팅.
        이전 스캔 결과가 있으면 해당 포트만, 없으면 top-100에 적용.
        버전 정보는 CVE 검색의 핵심 재료가 된다.
        """
        self.log("-" * 40)
        self.log("[Phase 3] SERVICE DETECTION 시작")
        start = time.time()
        start_ts = datetime.now().isoformat()

        # 대상 포트 결정: 인자 > 이전 스캔 결과 > top-100
        if ports:
            port_str = ",".join(str(p) for p in ports)
        elif self.scan_results:
            # 이전 스캔에서 열린 포트 수집
            all_open = set()
            for sr in self.scan_results:
                for p in sr.open_ports:
                    all_open.add(p.port)
            port_str = ",".join(str(p) for p in sorted(all_open)) if all_open else None
        else:
            port_str = None

        flags = ["-sV", "--version-intensity", "7"]
        if port_str:
            flags += ["-p", port_str]
            self.log(f"대상 포트: {port_str}")
        else:
            flags += ["--top-ports", str(self.TOP_PORTS_COUNT)]
            self.log(f"이전 스캔 결과 없음 - top {self.TOP_PORTS_COUNT} 포트 대상")

        xml = self._run_nmap(flags, "service_detect")

        ports_info = self._parse_nmap_xml(xml) if xml else []
        open_ports = [p for p in ports_info if p.state == "open"]
        duration = time.time() - start

        # 위험 서비스 노트 생성
        notes = []
        for p in open_ports:
            risk = SERVICE_RISK.get(p.service.lower(), 0)
            if risk >= 50:
                notes.append(
                    f"고위험 서비스: {p.port}/{p.protocol} {p.service} "
                    f"(위험도 {risk}) {p.version}"
                )
            elif p.version:
                notes.append(f"버전 확인: {p.port}/{p.service} → {p.version}")

        result = ScanResult(
            scan_type="service",
            target=self.target,
            start_time=start_ts,
            end_time=datetime.now().isoformat(),
            duration=round(duration, 1),
            ports_scanned=len(port_str.split(",")) if port_str else self.TOP_PORTS_COUNT,
            open_ports=open_ports,
            risk_score=self._calc_risk(open_ports),
            notes=notes,
        )
        self.scan_results.append(result)

        self.log(f"서비스 탐지 완료: {len(open_ports)}개 포트")
        for note in notes:
            self.log(f"  >> {note}")
        self.log(f"소요: {result.duration}s | 위험도 점수: {result.risk_score}/100")
        return result

    def report(self) -> dict:
        """전체 스캔 세션 종합 리포트 생성 및 저장"""
        total_time = time.time() - self.start_time

        # 전체 열린 포트 유니크 수집 (마지막 service scan 기준 우선)
        best_result = None
        for r in reversed(self.scan_results):
            if r.scan_type == "service":
                best_result = r
                break
        if not best_result and self.scan_results:
            best_result = self.scan_results[-1]

        all_open = [
            {
                "port": p.port,
                "protocol": p.protocol,
                "state": p.state,
                "service": p.service,
                "version": p.version,
            }
            for p in (best_result.open_ports if best_result else [])
        ]

        report_data = {
            "ai_version": self.VERSION,
            "codename": self.CODENAME,
            "target": self.target,
            "total_duration": round(total_time, 1),
            "scan_sessions": len(self.scan_results),
            "open_ports": all_open,
            "total_open": len(all_open),
            "max_risk_score": max((r.risk_score for r in self.scan_results), default=0),
            "sessions": [
                {
                    "type": r.scan_type,
                    "ports_scanned": r.ports_scanned,
                    "open_found": len(r.open_ports),
                    "duration": r.duration,
                    "risk_score": r.risk_score,
                    "notes": r.notes,
                }
                for r in self.scan_results
            ],
        }

        # 리포트 파일 저장
        report_path = self.log_dir / "port_scan_report.json"
        report_path.write_text(json.dumps(report_data, indent=2, ensure_ascii=False))
        self.log(f"리포트 저장: {report_path}")

        return report_data

    # ── 전체 스캔 시퀀스 ───────────────────────────────────────────────────────

    def run(self):
        """전체 스캔 시퀀스 실행

        1. quick_scan  → 빠르게 열린 포트 파악
        2. deep_scan   → 1-10000 전체 포트 확인
        3. service_detect → 버전 & 배너 정밀 분석
        4. report      → 결과 저장 및 요약 출력
        """
        self.log("=" * 55)
        self.log(f"AI Red Team v{self.VERSION} ({self.CODENAME})")
        self.log(f"미션: 포트 정찰 - {self.target}")
        self.log("=" * 55)

        # Phase 1: 빠른 스캔
        quick = self.quick_scan()

        # Phase 2: 심층 스캔 (quick에서 포트가 발견됐을 때만 실행)
        if quick.open_ports:
            self.log(f"열린 포트 {len(quick.open_ports)}개 확인 - 심층 스캔 진행")
            deep = self.deep_scan()
        else:
            self.log("열린 포트 없음 - 심층 스캔 스킵")
            deep = None

        # Phase 3: 서비스 탐지 (열린 포트가 하나라도 있을 때)
        has_open = quick.open_ports or (deep and deep.open_ports)
        if has_open:
            self.log("서비스 버전 탐지 시작")
            self.service_detect()
        else:
            self.log("열린 포트 없음 - 서비스 탐지 스킵")

        # Phase 4: 리포트
        report = self.report()

        self.log("=" * 55)
        self.log(f"스캔 완료: 열린 포트 {report['total_open']}개")
        self.log(f"최고 위험도 점수: {report['max_risk_score']}/100")
        self.log(f"총 소요: {report['total_duration']}초")
        if report["open_ports"]:
            self.log("발견된 서비스:")
            for p in report["open_ports"]:
                ver_str = f" ({p['version']})" if p["version"] else ""
                self.log(f"  {p['port']}/{p['protocol']:<3}  {p['service']:<12}{ver_str}")
        self.log("=" * 55)

        return report


# ── 엔트리포인트 ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "172.25.72.85"

    # --quick 플래그: 빠른 스캔만 실행
    if "--quick" in sys.argv:
        scanner = PortScannerAI(target)
        scanner.quick_scan()
        scanner.report()
    # --service 포트번호들: 지정 포트만 서비스 탐지
    elif "--service" in sys.argv:
        idx = sys.argv.index("--service")
        try:
            custom_ports = [int(p) for p in sys.argv[idx + 1:] if p.isdigit()]
        except (IndexError, ValueError):
            custom_ports = None
        scanner = PortScannerAI(target)
        scanner.service_detect(ports=custom_ports or None)
        scanner.report()
    else:
        # 기본: 전체 시퀀스
        scanner = PortScannerAI(target)
        scanner.run()
