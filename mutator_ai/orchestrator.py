import datetime
import json
import os
import re
import pathlib
from typing import Dict, Any, List, Optional

from .data_structures import VulnerabilityContext, AttackResult, AttackAttempt
from .llm_interface import LLMInterface
from .payload_generator import PayloadGenerator
from .result_analyzer import ResultAnalyzer
from .sandbox_executor import SandboxExecutor

class MutatorAIOrchestrator:
    def __init__(self, max_retries: int | None = None):
        self.max_retries = max_retries if max_retries is not None else int(os.getenv('MAX_RETRIES', 3))
        self.llm_interface = LLMInterface(api_key=os.getenv("LLM_API_KEY"))
        self.payload_generator = PayloadGenerator(self.llm_interface)
        self.result_analyzer = ResultAnalyzer(self.llm_interface)
        self.sandbox_executor = SandboxExecutor(self.llm_interface)

    def _infer_weakness(self, codes: Dict[str, str], flows: List[Any]) -> str:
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

[Task]
Based on the information, identify the specific type of security vulnerability.
Provide only the name of the vulnerability as a single short string (e.g., "SQL Injection", "Command Injection", "Cross-Site Scripting").
"""
        response = self.llm_interface.generate_text(prompt, temperature=0.1)
        inferred_weakness = response.strip()
        print(f"LLM inferred weakness: {inferred_weakness}")
        return inferred_weakness

    def _extract_codeblock_or_full(self, text: str) -> str:
        if not text:
            return ""
        m = re.search(r"```(?:[\w+\-]*)\n([\s\S]*?)```", text)
        if m:
            return m.group(1).strip()
        return text.strip()

    def _generate_pseudocode_via_llm(self, codes: Dict[str, str], flows: List[Any], file_path: str, language_hint: str) -> str:
        flow_lines = []
        if flows and flows[0]:
            for step in flows[0]:
                fn = step.get("function", "<unknown>")
                sid = step.get("id", "")
                line = step.get("line", "")
                flow_lines.append(f"- function: {fn}, id: {sid}, line: {line}")
        flow_description = "\n".join(flow_lines) if flow_lines else "No flow information available."

        snippet_pairs = []
        for k, v in codes.items():
            header = f"/* snippet id={k} */"
            snippet_pairs.append(header + "\n" + v)
        snippets_text = "\n\n".join(snippet_pairs)

        ext = pathlib.Path(file_path).suffix or ""
        ext = ext.lstrip(".")
        lang = language_hint or ext or "unknown"

        prompt = f"""You are an expert at writing concise, human-readable pseudocode for security analysis based on code snippets and their flow.
Generate a single pseudocode file that captures the high-level behavior and data flow of the provided code pieces.
Do not include destructive or executable shell commands. Keep variable names readable, and preserve the original values of long literals or variables. If the original values are unknown, use arbitrary values matching the original data types. Focus on control flow and data movement.

[Flow]
{flow_description}

[Code snippets with IDs]
{snippets_text}

[Output requirements]

Output only the pseudocode file content, with no additional explanations.

If possible, format it in the style of the original language, using function-like structures.

Do not include comments.

This pseudocode is intended for coverage measurement, so only extract code related to vulnerable functions from the original. Write it as faithfully as possible to the original style.

if original code's extension is ".ts" make convert to ".js" and save.

Also, for the functions generated in the pseudocode like this, be sure to export them using module.exports.
"""
        resp = self.llm_interface.generate_text(prompt, temperature=0.2)
        pseudocode = self._extract_codeblock_or_full(resp)
        return pseudocode

    def _parse_libspear_input(self, libspear_json: Dict[str, Any]) -> VulnerabilityContext:
        sink_info = libspear_json.get("sink", {})
        flows = libspear_json.get("flows", [])
        codes = libspear_json.get("codes", {})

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
                else:
                    language = extension
            except IndexError:
                pass

        function_name = ""
        function_line = 0
        if flows and flows[0]:
            relevant_step = flows[0][-2] if len(flows[0]) > 1 else flows[0][-1]
            function_name = relevant_step.get("function", "unknown_function")
            function_line = relevant_step.get("line", 0)

        sink_code = codes.get(str(sink_info.get("id", "")), "")
        before_code_parts = []
        if flows and flows[0]:
            for step in flows[0]:
                sid = step.get("id")
                if sid is None:
                    continue
                sid_str = str(sid)
                if sid_str in codes and sid_str != str(sink_info.get("id", "")):
                    before_code_parts.append(codes[sid_str])
        before_code = "\n".join(before_code_parts)

        pseudocode = ""
        try:
            pseudocode = self._generate_pseudocode_via_llm(codes, flows, file_path or "unknown", language)
        except Exception as e:
            print(f"Failed to generate pseudocode via LLM: {e}")
            pseudocode = ""

        return VulnerabilityContext(
            project=project_name,
            language=language,
            file_path=file_path,
            function_name=function_name,
            sink=sink_info.get("name", ""),
            known_weakness=[inferred_weakness],
            code_context={"before": before_code, "sinkLine": sink_code, "after": "", "pseudocode": pseudocode}
        )

    def _save_pseudocode_file(self, context: VulnerabilityContext) -> None:
        pseudo_code = context.code_context.get('pseudocode', '')
        if not pseudo_code:
            return
        original_file_path = context.file_path or "unknown"
        original_path = pathlib.Path(original_file_path)
        original_filename = original_path.name or "unknown"
        stem = original_path.stem or original_filename
        ext = original_path.suffix.lower().lstrip(".")

        # 파일명 결정: 원본이 .ts이면 반드시 .js로 저장 (P_<stem>.js)
        if ext == "ts":
            pseudo_filename = f"P_{stem}.js"
        else:
            pseudo_filename = f"P_{original_filename}"

        pseudo_folder = pathlib.Path("P_TARGET")
        try:
            pseudo_folder.mkdir(parents=True, exist_ok=True)
            pseudo_file_path = pseudo_folder / pseudo_filename
            with open(pseudo_file_path, "w", encoding="utf-8") as f:
                f.write(pseudo_code)
            print(f"Pseudocode saved to {pseudo_file_path}")
        except Exception as e:
            print(f"Failed to save pseudocode file: {e}")

    def run_attack_simulation(self, libspear_json: Dict[str, Any]) -> AttackResult:
        context = self._parse_libspear_input(libspear_json)
        self._save_pseudocode_file(context)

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

    def save_report(self, result: AttackResult, out_path: Optional[str] = None) -> None:
        out_path = out_path or os.getenv("MUTATOR_OUTPUT", "report_index_mid.json")
        try:
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump({
                    "status": result.status,
                    "successful_payload": getattr(result, "successful_payload", None),
                    "attempts": [a.__dict__ for a in result.attempts],
                    "vulnerability_context": {
                        "project": result.vulnerability_context.project,
                        "language": result.vulnerability_context.language,
                        "file_path": result.vulnerability_context.file_path,
                        "function_name": result.vulnerability_context.function_name,
                        "sink": result.vulnerability_context.sink,
                        "known_weakness": result.vulnerability_context.known_weakness,
                        "code_context": result.vulnerability_context.code_context,
                    }
                }, f, ensure_ascii=False, indent=2)
            print(f"Report saved to {out_path}")
        except Exception as e:
            print(f"Failed to save report: {e}")
