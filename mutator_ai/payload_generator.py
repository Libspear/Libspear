from .llm_interface import LLMInterface
from .data_structures import VulnerabilityContext, AttackAttempt

class PayloadGenerator:
    """공격 페이로드 생성을 담당"""
    def __init__(self, llm_interface: LLMInterface):
        self.llm = llm_interface

    def generate(self, context: VulnerabilityContext, previous_attempt: AttackAttempt | None = None) -> str:
        """취약점 컨텍스트와 이전 시도 결과를 바탕으로 페이로드 생성"""
        prompt = self._build_prompt(context, previous_attempt)
        payload = self.llm.generate_text(prompt, temperature=0.4)
        return payload.strip()

    def _build_prompt(self, context: VulnerabilityContext, previous_attempt: AttackAttempt | None) -> str:
        prompt = f"""You are an expert security researcher. Your task is to generate an attack payload based on the provided context.
Vulnerability Type: {context.known_weakness[0]}
Language: {context.language}
Sink Function: {context.sink}
Code Context:
...
{context.code_context.get('before', '')}
// Sink Line
{context.code_context.get('sinkLine', '')}
{context.code_context.get('after', '')}
...

Based on the information above, generate a concise, effective payload for a \"{context.known_weakness[0]}\" attack.
"""
        if previous_attempt and not previous_attempt.is_successful:
            prompt += f"""\nThe previous attempt failed.
- Previous Payload: {previous_attempt.payload}
- Reason for failure: {previous_attempt.analysis_reason}

Analyze the reason for failure and generate a new, modified payload to overcome this issue.
"""
        prompt += "\nReturn only the raw payload, with no explanation or surrounding text."
        return prompt