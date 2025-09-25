# Mutator AI - AI 기반 취약점 공격 시뮬레이터

## 1. 개요

Mutator AI는 정적 분석 도구(예: CodeQL)에서 발견된 보안 취약점 정보를 바탕으로, LLM(대규모 언어 모델)을 사용하여 실제 공격 페이로드를 자동으로 생성하고 **그 실행 결과를 다시 LLM으로 시뮬레이션하여** 취약점의 유효성을 검증하는 시스템입니다.

이 시스템은 실제 테스트 환경을 구축하는 대신, 공격 페이로드 생성, **가상 샌드박스 환경에서의 실행 시뮬레이션**, 결과 분석 및 피드백을 통한 페이로드 수정을 반복하여 지능적으로 실제 공격 가능성을 탐색합니다.

## 2. 주요 기능

- **AI 기반 페이로드 생성**: CodeQL 분석 결과(코드 컨텍스트, 취약점 유형)를 바탕으로 OpenAI GPT 모델을 사용하여 표적화된 공격 페이로드를 생성합니다.
- **LLM을 이용한 실행 시뮬레이션**: 실제 테스트 환경 없이, 생성된 페이로드의 실행 결과를 또 다른 LLM을 통해 '가상'으로 시뮬레이션하여 현실적인 로그를 생성합니다.
- **지능형 피드백 루프**: 공격 시뮬레이션이 실패할 경우, 실패 원인을 AI가 분석하여 다음 시도에서 더 정교하고 성공 확률이 높은 페이로드를 생성합니다.
- **모듈식 아키텍처**: 각 기능(오케스트레이터, 페이로드 생성, 샌드박스, 결과 분석)이 명확하게 분리되어 있어 유지보수 및 확장이 용이합니다.
- **환경 변수 기반 설정**: API 키, 모델 이름, 재시도 횟수 등 주요 설정을 `.env` 파일로 분리하여 코드 수정 없이 손쉽게 변경할 수 있습니다.

## 3. 프로젝트 구조

```
/mutAI
├── .env                  # API 키, 모델 등 환경 변수 설정 파일
├── codeql_input.json     # CodeQL 분석 결과 입력 샘플
├── requirements.txt      # 필요한 Python 라이브러리 목록
├── README.md             # 프로젝트 설명 파일
└── mutator_ai/           # 메인 파이썬 패키지
    ├── __init__.py
    ├── main.py             # 시뮬레이션 실행 시작점
    ├── orchestrator.py     # 전체 프로세스 지휘
    ├── data_structures.py  # 데이터 객체 정의
    ├── llm_interface.py    # LLM API 연동
    ├── payload_generator.py# 페이로드 생성 로직
    ├── result_analyzer.py  # 실행 결과 분석 로직
    └── sandbox_executor.py # 공격 실행 시뮬레이터
```

## 4. JSON 데이터 구조

### 4.1. 입력: `codeql_input.json`

시뮬레이션의 입력으로 사용되는 CodeQL 분석 결과 예시입니다.

- `project`: 프로젝트 이름
- `language`: 사용된 프로그래밍 언어
- `file`: 취약점이 발견된 파일 정보 (`name`, `path`)
- `function`: 취약점이 발견된 함수 정보 (`name`, `signature`, `line`)
- `flow`: 데이터 흐름 정보
    - `inputSource`: 데이터가 처음 입력된 소스 (예: HTTP 요청)
    - `sink`: 데이터가 최종적으로 도달하여 취약점을 유발하는 함수 (예: `executeQuery`)
- `codeContext`: 취약한 코드 주변의 컨텍스트
- `metadata`: 기타 메타데이터 (`knownWeakness` 등)

### 4.2. 출력: `report_*.json`

시뮬레이션 완료 후 생성되는 결과 보고서입니다.

- `status`: 시뮬레이션의 최종 결과 (`SUCCESS` 또는 `FAILED_MAX_RETRIES`)
- `vulnerability_context`: 시뮬레이션에 사용된 초기 취약점 정보
- `successful_payload`: 공격에 성공했을 경우, 해당 페이로드
- `attempts_history`: AI의 모든 공격 시도에 대한 상세 이력 배열

## 5. 주요 코드 파일 설명

-   **`main.py`**: 전체 시뮬레이션의 시작점(Entrypoint)입니다. `.env` 파일과 `codeql_input.json`을 로드하고 `MutatorAIOrchestrator`를 생성하여 시뮬레이션을 실행합니다.

-   **`data_structures.py`**: 프로젝트 전반에서 사용되는 데이터 구조를 정의합니다. `VulnerabilityContext`, `AttackAttempt`, `AttackResult` 등의 데이터 클래스를 통해 코드의 안정성과 가독성을 높입니다.

-   **`llm_interface.py`**: 대규모 언어 모델(LLM) API와의 통신을 담당하는 추상화 계층입니다. `generate_text` 메서드는 실제 OpenAI API를 호출하며, `gpt-4o-mini`를 기본 모델로 사용합니다. 또한, API 키, 할당량, 서버 오류 등 다양한 예외 상황을 처리하는 로직이 포함되어 안정성을 높였습니다.

-   **`payload_generator.py`**: 공격 페이로드를 생성하는 역할을 합니다. `generate` 메서드는 취약점 정보와 이전 공격의 실패 원인을 바탕으로 LLM에게 전달할 상세한 프롬프트를 동적으로 구성합니다.

-   **`sandbox_executor.py`**: 생성된 페이로드를 실행하는 가상의 샌드박스 환경입니다. `execute` 메서드는 단순히 페이로드 패턴을 분석하는 대신, **LLM을 활용하여** 해당 페이로드가 실제 환경에서 실행되었을 때 나타날 법한 **실행 로그를 동적으로 생성**합니다. 이 접근법을 통해 더 현실적이고 예측 불가능한 결과를 시뮬레이션할 수 있습니다.

-   **`result_analyzer.py`**: 샌드박스의 실행 로그를 분석하여 공격의 성공 여부를 판단합니다. `analyze` 메서드는 로그를 바탕으로 LLM에게 성공/실패 판단을 요청하는 프롬프트를 만듭니다. LLM이 반환한 응답에서 마크다운 형식을 포함한 JSON을 안정적으로 추출 및 파싱하여 구조화된 결과를 반환합니다.

-   **`orchestrator.py`**: 이 시스템의 '두뇌' 역할을 하는 핵심 컨트롤러입니다. `run_attack_simulation` 메서드가 전체 피드백 루프를 관리합니다. 페이로드 생성, 실행, 결과 분석을 순차적으로 호출하며, 성공하거나 최대 재시도 횟수에 도달할 때까지 이 과정을 반복하고 최종 보고서를 저장합니다.

## 6. 설치 및 설정

1.  **필요 라이브러리 설치**
    
    프로젝트 루트 디렉토리에서 다음 명령어를 실행하여 필요한 라이브러리를 설치합니다.
    ```bash
    pip install -r requirements.txt
    ```

2.  **환경 변수 설정 (`.env`)**

    프로젝트 루트에 있는 `.env` 파일을 열고, 다음과 같이 자신의 환경에 맞게 값을 설정합니다.

    ```dotenv
    # .env
    # OpenAI API 키를 입력하세요.
    LLM_API_KEY="YOUR_OPENAI_API_KEY"

    # 최대 재시도 횟수
    MAX_RETRIES=3

    # 사용할 OpenAI 모델 이름 (예: gpt-4o, gpt-4-turbo, gpt-4o-mini)
    # 설정하지 않을 경우 gpt-4o-mini가 기본으로 사용됩니다.
    OPENAI_MODEL="gpt-4o-mini"
    ```

3.  **입력 데이터 준비 (`codeql_input.json`)**

    `codeql_input.json` 파일에 분석할 CodeQL 분석 결과를 JSON 형식으로 입력합니다. 현재 제공된 샘플을 기반으로 수정하여 사용할 수 있습니다.

## 7. 실행 방법

모든 설정이 완료되면, 프로젝트 루트 디렉토리에서 다음 명령어를 실행하여 공격 시뮬레이션을 시작합니다.

```bash
python3 -m mutator_ai.main
```

실행이 완료되면, 시뮬레이션 결과가 담긴 `report_*.json` 파일이 루트 디렉토리에 생성됩니다.
