
import datetime
import json
import os
from typing import Dict, Any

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

    def run_attack_simulation(self, codeql_json: Dict[str, Any]) -> AttackResult:
        """하나의 취약점에 대한 공격 시뮬레이션 실행"""
        context = VulnerabilityContext(
            project=codeql_json["project"],
            language=codeql_json["language"],
            file_path=codeql_json["file"]["path"],
            function_name=codeql_json["function"]["name"],
            sink=codeql_json["flow"]["sink"],
            known_weakness=codeql_json["metadata"]["knownWeakness"],
            code_context=codeql_json["codeContext"]
        )
        
        result = AttackResult(vulnerability_context=context, status="PENDING")
        last_attempt = None

        for i in range(self.max_retries):
            print(f"\n--- ATTEMPT {i+1}/{self.max_retries} ---")
            
            payload = self.payload_generator.generate(context, last_attempt)
            log = self.sandbox_executor.execute(payload, context)
            analysis = self.result_analyzer.analyze(payload, log, context)
            
            attempt = AttackAttempt(
                payload=payload,
                timestamp=datetime.datetime.now().isoformat(),
                is_successful=analysis.get("success", False),
                execution_log=log,
                analysis_reason=analysis.get("reason", "Unknown")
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
