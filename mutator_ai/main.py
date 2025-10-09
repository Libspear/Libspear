import json
from dotenv import load_dotenv
from mutator_ai.orchestrator import MutatorAIOrchestrator

def main():
    """메인 실행 함수"""
    load_dotenv()

    input_file = "C:\\Users\\uko\\Desktop\\mutAI\\report\\report.json"
    print(f"Loading analysis results from {input_file}...")

    try:
        with open(input_file, 'r', encoding='utf-8') as f:
            libspear_input_json = json.load(f)
    except FileNotFoundError:
        print(f"Error: {input_file} not found. Please ensure the file exists.")
        return
    except json.JSONDecodeError:
        print(f"Error: Could not decode JSON from {input_file}.")
        return

    print("Starting Mutator AI Attack Simulation...")
    orchestrator = MutatorAIOrchestrator()
    # 수정된 Orchestrator는 이제 Libspear JSON을 직접 처리합니다.
    final_result = orchestrator.run_attack_simulation(libspear_input_json)
    
    print("\n--- SIMULATION COMPLETE ---")
    print(f"Final Status: {final_result.status}")
    if final_result.successful_payload:
        print(f"Successful Payload: {final_result.successful_payload}")

if __name__ == "__main__":
    main()
