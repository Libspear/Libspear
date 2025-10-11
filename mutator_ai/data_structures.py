
from dataclasses import dataclass, field
from typing import List, Dict, Any

@dataclass
class VulnerabilityContext:
    """CodeQL 분석 결과 JSON을 파싱하여 담는 데이터 클래스"""
    project: str
    language: str
    file_path: str
    function_name: str
    sink: str
    sink_id: str
    known_weakness: List[str]
    code_context: Dict[str, str]

@dataclass
class AttackAttempt:
    """개별 공격 시도를 기록하는 데이터 클래스"""
    payload: str
    timestamp: str
    is_successful: bool = False
    execution_log: str = ""
    analysis_reason: str = ""
    simulated_code: str = "" # 시뮬레이션된 전체 코드를 저장

@dataclass
class AttackResult:
    """최종 공격 결과를 담는 데이터 클래스"""
    vulnerability_context: VulnerabilityContext
    status: str # SUCCESS, FAILED_MAX_RETRIES
    successful_payload: str | None = None
    attempts: List[AttackAttempt] = field(default_factory=list)
