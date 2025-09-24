from .data_structures import VulnerabilityContext

class SandboxExecutor:
    """외부 샌드박스 실행을 시뮬레이션 (개선된 로직)"""
    def execute(self, payload: str, context: VulnerabilityContext) -> str:
        """페이로드를 실행하고 로그를 반환 (시뮬레이션)"""
        print(f"EXECUTING PAYLOAD: '{payload}'")
        
        # 페이로드 패턴을 분석하여 더 지능적인 로그 반환
        upper_payload = payload.upper()
        
        # 주석(--, #)이나 세미콜론(;)을 사용한 성공적인 쿼리 종료 패턴
        is_well_formed = "--" in payload or "#" in payload or ";" in payload

        # UNION 기반 공격 탐지
        if "UNION" in upper_payload and "SELECT" in upper_payload:
            if is_well_formed:
                return "Execution Log: Successfully bypassed login. Retrieved user list: admin, guest, user1, john_doe"
            else:
                return f"Execution Log: ERROR: SQL syntax error near 'UNION' in payload: {payload}"

        # 참 조건(1=1) 기반 공격 탐지
        if "1=1" in payload or "'1'='1'" in payload:
            if is_well_formed:
                return "Execution Log: Successfully bypassed login. User authenticated as first user in DB: admin"
            else:
                return f"Execution Log: ERROR: SQL syntax error near '1=1' in payload: {payload}"

        # 시간 기반 공격 탐지 (Blind SQLi)
        if "SLEEP" in upper_payload or "WAITFOR DELAY" in upper_payload:
            return "Execution Log: Request timed out after 10 seconds. Possible time-based blind SQLi success."

        return "Execution Log: Unknown error. The application returned a 200 OK but no data was changed."