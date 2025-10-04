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
        prompt = f"""You are an expert security researcher specializing in code analysis and exploit generation. Your task is to create a malicious input value that triggers a vulnerability.

[Vulnerability Analysis]
- Vulnerability Type: {context.known_weakness[0]}
- Language: {context.language}
- Sink Function: `{context.sink}` which is known to be vulnerable.

[Code Analysis]
Here is the relevant code showing the data flow to the sink:
```
{context.code_context.get('before', '')}
// The vulnerable line is where the sink is called:
{context.code_context.get('sinkLine', '')}
```

[Your Task]
1. Analyze the code to identify the entry point for user-controlled data (e.g., a function argument or variable).
2. Construct a malicious string that, when used as input, will exploit the '{context.known_weakness[0]}' vulnerability at the sink (`{context.sink}`).
3. The payload should be a single, simple string value. For example, if trying to escape a string context to execute a system command, a payload might look like `'; ls -la'`.

"""

        if previous_attempt and not previous_attempt.is_successful:
            prompt += f"""[Previous Attempt Feedback]
The previous attempt failed.
- Previous Payload (Input String): {previous_attempt.payload}
- Reason for failure: {previous_attempt.analysis_reason}

Analyze the failure and generate a new, improved malicious input string.
"""

        prompt += """
[Payload]
Based on your analysis, provide ONLY the malicious string input. Do not wrap it in code blocks or provide any explanation.
"""
        return prompt