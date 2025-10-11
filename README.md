# mutAI: AI 기반 취약점 분석 및 익스플로잇 생성 도구

## 1. 개요

`mutAI`는 정적 분석 도구에서 발견된 보안 취약점 정보를 바탕으로, LLM(대규모 언어 모델)을 사용하여 실제 공격 페이로드를 자동으로 생성하고, **실제 샌드박스 환경에서 퍼징(Fuzzing)을 통해 실행하여** 취약점의 유효성을 검증하는 시스템입니다.

이 시스템은 공격 페이로드 생성, `Node.js` 기반 샌드박스 환경에서의 실제 실행, 커버리지 측정, 결과 분석(stderr, 크래시 로그), 그리고 피드백을 통한 페이로드 수정을 반복하여 지능적으로 실제 공격 가능성을 탐색합니다.

## 2. 주요 기능

- **AI 기반 취약점 추론**: 데이터 흐름 및 코드 스니펫을 분석하여 Command Injection과 같은 보안 취약점을 자동으로 식별합니다.
- **자동 의사 코드 생성**: 분석된 코드를 바탕으로 테스트 및 커버리지 측정을 위한 실행 가능한 의사 코드(Javascript)를 생성합니다. (미정의 함수에 대한 스텁 자동 생성 포함)
- **지능형 페이로드 생성**: 식별된 취약점과 이전 공격 시도의 피드백(크래시 정보, 커버리지)을 바탕으로 지능적으로 다음 공격 페이로드를 생성합니다.
- **샌드박스 환경에서의 실제 실행**: 생성된 페이로드를 `Node.js` 기반의 샌드박스 환경에서 실제로 실행하고, 커버리지를 측정하며 성공 여부를 자동으로 분석합니다.
- **자동화된 피드백 루프**: `공격 시도 -> 실제 실행 및 커버리지 측정 -> 결과 분석 (성공/실패/크래시) -> 피드백을 통한 새로운 페이로드 생성`의 전체 과정을 자동화합니다.

## 3. 프로젝트 구조

```
/mutAI
├── .env                  # API 키, 모델 등 환경 변수 설정 파일
├── .gitignore            # Git 예외 처리 파일
├── requirements.txt      # 필요한 Python 라이브러리 목록
├── README.md             # 프로젝트 설명 파일
├── mutator_ai/           # 메인 파이썬 패키지
│   ├── main.py           # 시뮬레이션 실행 시작점
│   ├── orchestrator.py   # 전체 프로세스 지휘
│   └── ...
├── coverage/             # 커버리지 측정 및 퍼징 샌드박스 환경 (Node.js)
│   ├── core/
│   │   ├── fuzzer.js
│   │   └── fuzzer_interface.js
│   └── ...
├── P_TARGET/             # AI가 생성한 테스트용 의사 코드가 저장되는 곳
└── report/
    └── report.json       # 초기 분석 데이터 입력 파일
```

## 4. 주요 코드 파일 설명

-   **`mutator_ai/main.py`**: 전체 시뮬레이션의 시작점입니다. `.env` 파일과 `report/report.json`을 로드하고 `MutatorAIOrchestrator`를 생성하여 시뮬레이션을 실행합니다.

-   **`mutator_ai/orchestrator.py`**: 이 시스템의 '두뇌' 역할을 하는 핵심 컨트롤러입니다. `run_attack_simulation` 메서드가 전체 피드백 루프를 관리합니다. 페이로드 생성, 샌드박스 실행, 결과 분석을 순차적으로 호출하며, 성공하거나 최대 재시도 횟수에 도달할 때까지 이 과정을 반복하고 최종 보고서를 저장합니다. **특히, 샌드박스 실행 후 `stderr` 출력과 `coverage/corpus`에 생성되는 크래시 로그를 직접 확인하여 성공/실패를 판단하는 핵심 로직이 포함되어 있습니다.**

-   **`mutator_ai/sandbox_executor.py`**: 생성된 페이로드를 샌드박스에서 실행하는 역할을 합니다. `execute` 메서드는 `coverage/main.py`를 `python3` 하위 프로세스로 실행하여 `Node.js` 퍼저를 구동시키고, 그 결과(stdout, stderr)를 반환합니다.

-   **`coverage/core/fuzzer_interface.js`**: `mutator_ai`에 의해 실행되는 `Node.js` 퍼저의 인터페이스입니다. 스크립트로 실행될 때(`stdin`이 TTY가 아닐 때)는 입력을 받아 퍼저를 한 번 실행하고, 커버리지 결과를 출력한 뒤 자동으로 종료되도록 수정되었습니다. 이를 통해 타임아웃 문제를 해결했습니다.

-   **`mutator_ai/payload_generator.py`**: 공격 페이로드를 생성합니다. `generate` 메서드는 취약점 정보와 이전 공격의 실패 원인(stderr, 크래시 로그 메시지), 커버리지 정보를 바탕으로 LLM에게 전달할 상세한 프롬프트를 동적으로 구성합니다.

-   **`mutator_ai/result_analyzer.py`**: 초기 설계에 포함되었으나, 현재는 `orchestrator.py`가 직접 결과 분석을 수행하므로 **사용되지 않습니다(deprecated).**

## 5. 설치 및 설정

1.  **필요 도구 설치**
    
    ```bash
    # Python 3 및 pip
    # Node.js
    pip install -r requirements.txt
    ```

2.  **환경 변수 설정 (`.env`)**

    프로젝트 루트에 `.env` 파일을 생성하고, 다음과 같이 자신의 환경에 맞게 값을 설정합니다.

    ```dotenv
    # .env
    # OpenAI API 키를 입력하세요.
    LLM_API_KEY="YOUR_OPENAI_API_KEY"

    # 최대 재시도 횟수
    MAX_RETRIES=3

    # 사용할 OpenAI 모델 이름 (예: gpt-4o, gpt-4-turbo)
    OPENAI_MODEL="gpt-4o"

    # 커버리지 측정 대상 디렉터리 (수정하지 마세요)
    TARGET_DIR="P_TARGET"
    ```

3.  **입력 데이터 준비 (`report/report.json`)**

    `report/report.json` 파일에 분석할 초기 데이터를 JSON 형식으로 입력합니다.

## 6. 실행 방법

모든 설정이 완료되면, 프로젝트 루트 디렉토리에서 다음 명령어를 실행하여 공격 시뮬레이션을 시작합니다.

```bash
python3 -m mutator_ai.main
```

실행이 완료되면, 시뮬레이션 결과가 담긴 `report_index_mid.json` 파일이 루트 디렉토리에 생성됩니다.
