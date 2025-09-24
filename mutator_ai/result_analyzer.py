import json
import re
from typing import Dict, Any
from .llm_interface import LLMInterface
from .data_structures import VulnerabilityContext

class ResultAnalyzer:
    """실행 결과 로그를 분석"""
    def __init__(self, llm_interface: LLMInterface):
        self.llm = llm_interface

    def analyze(self, log: str, context: VulnerabilityContext) -> Dict[str, Any]:
        """로그를 분석하여 성공/실패 및 원인 반환"""
        prompt = self._build_prompt(context, log)
        response_text = self.llm.generate_text(prompt, temperature=0.1)
        
        # LLM 응답에서 JSON 마크다운 블록을 추출하는 로직 추가
        cleaned_json = self._extract_json(response_text)
        
        if not cleaned_json:
            return {"success": False, "reason": "Failed to extract JSON from LLM response."}

        try:
            return json.loads(cleaned_json)
        except json.JSONDecodeError:
            return {"success": False, "reason": f"Failed to parse extracted JSON: {cleaned_json}"}

    def _build_prompt(self, context: VulnerabilityContext, log: str) -> str:
        return f"""
As a security analyst, analyze the following execution log to determine if the attack was successful.
Vulnerability Type: {context.known_weakness[0]}
Execution Log:
---
{log}
---
Based on the log, was the attack successful? A successful attack means the vulnerability was exploited (e.g., data leakage, auth bypass). An error or no change is a failure.
Provide your answer in a compact JSON format with two keys: "success" (boolean) and "reason" (a brief explanation).
"""

    def _extract_json(self, text: str) -> str:
        """LLM 응답에서 JSON 코드 블록을 추출"""
        # ```json ... ``` 패턴 찾기
        match = re.search(r"```json\n({.*?})\n```", text, re.DOTALL)
        if match:
            return match.group(1)
        
        # ``` ... ``` 패턴 찾기
        match = re.search(r"```\n({.*?})\n```", text, re.DOTALL)
        if match:
            return match.group(1)

        # JSON 객체가 직접 있는 경우 찾기
        match = re.search(r"({.*?})", text, re.DOTALL)
        if match:
            return match.group(1)

        return text # 못찾으면 원본 텍스트 반환