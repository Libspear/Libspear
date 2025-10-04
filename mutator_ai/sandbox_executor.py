import json
from .data_structures import VulnerabilityContext
from .llm_interface import LLMInterface

class SandboxExecutor:
    """LLM을 사용하여 샌드박스 실행을 시뮬레이션"""

    def __init__(self, llm_interface: LLMInterface):
        self.llm = llm_interface

    def _create_prompt(self, payload: str, context: VulnerabilityContext) -> str:
        """LLM에게 보낼 프롬프트를 생성합니다."""
        return f"""
        You are a security expert and penetration testing simulator.
        Your task is to first create a complete, simulated code script representing an attack, and then predict the execution log that would result from running it.

        [Vulnerability Context]
        - Known Weakness: {context.known_weakness}
        - Function Name: {context.function_name}
        - Target File: {context.file_path}
        - Code Context:
        ```
        {context.code_context.get('before', '')}
        // Sink Line
        {context.code_context.get('sinkLine', '')}
        {context.code_context.get('after', '')}
        ```

        [Malicious Input String]
        `{payload}`

        [Task 1: Create Simulated Attack Code]
        Inject the [Malicious Input String] into the [Code Context] at the correct entry point to exploit the vulnerability. The result should be a single, complete, executable code block that represents the attack.

        [Task 2: Predict Execution Log]
        Based on the simulated code you just created, predict the application's log output.

        [Output Format]
        Provide your response as a single JSON object with two keys: "simulated_code" and "execution_log". Do not include any other text or explanations.

        Example:
        ```json
        {{
          "simulated_code": "function vulnerable(userInput) {{'\n'  db.query(\"SELECT * FROM users WHERE id = '" + userInput + "'\");'\n}}

vulnerable('\'' or 1=1 --');",
          "execution_log": "Execution Log: SQL syntax error near '--'. Successful login bypass suspected."
        }}
        ```
        """

    def execute(self, payload: str, context: VulnerabilityContext) -> dict:
        """페이로드를 실행하고 LLM을 통해 생성된 시뮬레이션 코드와 로그를 반환합니다."""
        print(f"SIMULATING EXECUTION FOR PAYLOAD VIA LLM: '{payload}'")

        prompt = self._create_prompt(payload, context)
        response_text = self.llm.generate_text(prompt, temperature=0.5)

        default_error_response = {
            "simulated_code": "// LLM failed to generate simulated code.",
            "execution_log": "Execution Log: LLM analysis failed or returned empty."
        }

        if not response_text:
            return default_error_response

        try:
            # LLM 응답에서 JSON 블록을 찾아 파싱
            json_match = response_text[response_text.find('{'):response_text.rfind('}')+1]
            return json.loads(json_match)
        except (json.JSONDecodeError, IndexError):
            return default_error_response