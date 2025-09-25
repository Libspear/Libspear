from .data_structures import VulnerabilityContext
from .llm_interface import LLMInterface

class SandboxExecutor:
    """LLM을 사용하여 샌드박스 실행을 시뮬레이션"""

    def __init__(self, llm_interface: LLMInterface):
        """LLM 인터페이스를 주입받습니다."""
        self.llm = llm_interface

    def _create_prompt(self, payload: str, context: VulnerabilityContext) -> str:
        """LLM에게 보낼 프롬프트를 생성합니다."""
        return f"""
        당신은 보안 전문가이자 침투 테스트 시뮬레이터입니다.
        주어진 취약점 컨텍스트에 대해 아래 페이로드가 실행되었을 때 어떤 결과가 나올지 예측하고, 실제 애플리케이션이 반환할 법한 '실행 로그'를 생성해주세요.

        [취약점 컨텍스트]
        - 알려진 취약점: {context.known_weakness}
        - 함수명: {context.function_name}
        - 분석 대상 파일: {context.file_path}
        - 관련 코드 내용:
        ```
        {context.code_context.get('before', '')}
        // Sink Line
        {context.code_context.get('sinkLine', '')}
        {context.code_context.get('after', '')}
        ```

        [실행할 페이로드]
        {payload}

        [지침]
        - 페이로드가 성공할지, 실패할지, 아니면 예상치 못한 동작을 할지 판단해주세요.
        - 실제 시스템 로그처럼 보이게 작성해주세요. (예: "Execution Log: Successfully bypassed login...", "Execution Log: ERROR: SQL syntax error...")
        - 너무 길지 않게, 핵심 결과만 요약해서 한두 문장으로 작성해주세요.
        - 다른 설명 없이 로그 내용만 반환해주세요.
        """

    def execute(self, payload: str, context: VulnerabilityContext) -> str:
        """페이로드를 실행하고 LLM을 통해 생성된 로그를 반환합니다."""
        print(f"EXECUTING PAYLOAD VIA LLM: '{payload}'")

        # LLM에게 보낼 프롬프트 생성
        prompt = self._create_prompt(payload, context)

        # LLM을 호출하여 결과 로그 생성
        log_result = self.llm.generate_text(prompt, temperature=0.5)

        # LLM 응답이 비어있을 경우 기본 메시지 반환
        if not log_result:
            return "Execution Log: LLM analysis failed or returned empty. The application might have shown a generic error."

        return log_result
