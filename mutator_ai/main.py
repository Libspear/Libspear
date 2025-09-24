import json
from dotenv import load_dotenv
from mutator_ai.orchestrator import MutatorAIOrchestrator

# .env 파일에서 환경 변수를 로드
load_dotenv()

def main():
    """메인 실행 함수"""
    # JSON 파일에서 CodeQL 분석 결과를 로드
    try:
        with open("codeql_input.json", 'r', encoding='utf-8') as f:
            codeql_input_json = json.load(f)
    except FileNotFoundError:
        print("Error: codeql_input.json not found. Please create it.")
        return
    except json.JSONDecodeError:
        print("Error: Could not decode JSON from codeql_input.json.")
        return

    print("Starting Mutator AI Attack Simulation...")
    # Orchestrator는 이제 환경 변수에서 MAX_RETRIES를 자동으로 읽습니다.
    orchestrator = MutatorAIOrchestrator()
    final_result = orchestrator.run_attack_simulation(codeql_input_json)
    
    print("\n--- SIMULATION COMPLETE ---")
    print(f"Final Status: {final_result.status}")
    if final_result.successful_payload:
        print(f"Successful Payload: {final_result.successful_payload}")

if __name__ == "__main__":
    main()