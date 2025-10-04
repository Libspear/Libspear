
import datetime
import json
import os
from typing import Dict, Any, List

from .data_structures import VulnerabilityContext, AttackResult, AttackAttempt
from .llm_interface import LLMInterface
from .payload_generator import PayloadGenerator
from .result_analyzer import ResultAnalyzer
from .sandbox_executor import SandboxExecutor

class MutatorAIOrchestrator:
    """전체 프로세스 오케스트레이션"""
    def __init__(self, max_retries: int | None = None):
        self.max_retries = max_retries if max_retries is not None else int(os.getenv('MAX_RETRIES', 3))
        self.llm_interface = LLMInterface(api_key=os.getenv("LLM_API_KEY"))
        self.payload_generator = PayloadGenerator(self.llm_interface)
        self.result_analyzer = ResultAnalyzer(self.llm_interface)
        self.sandbox_executor = SandboxExecutor(self.llm_interface)

    def _infer_weakness(self, codes: Dict[str, str], flows: List[Any]) -> str:
        """LLM을 사용하여 코드에서 취약점을 추론합니다."""
        print("Inferring weakness from code context via LLM...")
        flow_description = ""
        if flows and flows[0]:
            flow_path = " -> ".join([step.get("function", "unknown") for step in flows[0]])
            flow_description = f"Data flow: {flow_path}"

        code_snippets = "\n---\n".join(codes.values())

        prompt = f"""
        As a security analyst, analyze the following data flow and code snippets to determine the most likely security vulnerability.

        [Data Flow]
        {flow_description}

        [Code Snippets]
        ```
        {code_snippets}
        ```

        [Task]
        Based on the information, identify the specific type of security vulnerability.
        Provide only the name of the vulnerability as a string.
        """
        
        response = self.llm_interface.generate_text(prompt, temperature=0.1)
        inferred_weakness = response.strip()
        print(f"LLM inferred weakness: {inferred_weakness}")
        return inferred_weakness

    def _parse_libspear_input(self, libspear_json: Dict[str, Any]) -> VulnerabilityContext:
        """Libspear 입력을 파싱하고 분석하여 VulnerabilityContext를 빌드합니다."""
        sink_info = libspear_json.get("sink", {})
        flows = libspear_json.get("flows", [])
        codes = libspear_json.get("codes", {})

        # LLM으로 약점 추론
        inferred_weakness = self._infer_weakness(codes, flows)

        project_name = "UnknownProject"
        language = "unknown"
        file_path = sink_info.get("filename", "")
        if file_path:
            try:
                project_name = file_path.split('/')[-1].split('.')[0]
                extension = file_path.split('.')[-1]
                lang_map = {'ts': 'typescript', 'js': 'javascript', 'java': 'java', 'py': 'python'}
                if extension in lang_map:
                    language = lang_map[extension]
            except IndexError:
                pass

        function_name = ""
        function_line = 0
        if flows and flows[0]:
            relevant_step = flows[0][-2] if len(flows[0]) > 1 else flows[0][-1]
            function_name = relevant_step.get("function", "unknown_function")
            function_line = relevant_step.get("line", 0)

        flow_path = [step.get("function", "") for step in flows[0]] if flows and flows[0] else []

        sink_code = codes.get(str(sink_info.get("id", "")), "")
        before_code_parts = [codes[str(step.get("id"))] for step in flows[0] if str(step.get("id")) != str(sink_info.get("id")) and str(step.get("id")) in codes]
        before_code = "\n".join(before_code_parts)

        return VulnerabilityContext(
            project=project_name,
            language=language,
            file_path=file_path,
            function_name=function_name,
            sink=sink_info.get("name", ""),
            known_weakness=[inferred_weakness],
            code_context={"before": before_code, "sinkLine": sink_code, "after": ""}
        )

    def run_attack_simulation(self, libspear_json: Dict[str, Any]) -> AttackResult:
        """하나의 취약점에 대한 공격 시뮬레이션 실행"""
        context = self._parse_libspear_input(libspear_json)
        
        result = AttackResult(vulnerability_context=context, status="PENDING")
        last_attempt = None

        for i in range(self.max_retries):
            print(f"\n--- ATTEMPT {i+1}/{self.max_retries} ---")
            
            payload = self.payload_generator.generate(context, last_attempt)
            sim_result = self.sandbox_executor.execute(payload, context)
            analysis = self.result_analyzer.analyze(payload, sim_result.get("execution_log", ""), context)
            
            attempt = AttackAttempt(
                payload=payload,
                timestamp=datetime.datetime.now().isoformat(),
                is_successful=analysis.get("success", False),
                execution_log=sim_result.get("execution_log", ""),
                analysis_reason=analysis.get("reason", "Unknown"),
                simulated_code=sim_result.get("simulated_code", "// Code not generated.")
            )
            result.attempts.append(attempt)
            
            if attempt.is_successful:
                print(f"SUCCESS! Reason: {attempt.analysis_reason}")
                result.status = "SUCCESS"
                result.successful_payload = payload
                break
            else:
                print(f"FAILED. Reason: {attempt.analysis_reason}")
                last_attempt = attempt
        
        if result.status != "SUCCESS":
            result.status = "FAILED_MAX_RETRIES"
            print("\n--- Attack Simulation FAILED after max retries ---")

        self.save_report(result)
        return result

    def save_report(self, result: AttackResult):
        """결과를 파일로 저장"""
        report_data = {
            "status": result.status,
            "vulnerability_context": result.vulnerability_context.__dict__,
            "successful_payload": result.successful_payload,
            "attempts_history": [atm.__dict__ for atm in result.attempts]
        }
        filename = f"report_{result.vulnerability_context.project}_{result.vulnerability_context.function_name}.json"
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)
        print(f"\nReport saved to {filename}")
