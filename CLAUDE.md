# unicornhttps 프로젝트 지침 — Orca 멀티 병렬 에이전트 오케스트레이션 규칙

## 역할 고정 및 토큰 배분 (Claude Pro 30% : MCode 70%)

- **지휘자(Coordinator)**: **Opus 5.5 (`claude-opus-5-5`)**. 이 워크스페이스에서 사용자와 대화하는 메인 세션이 지휘자다.
- **작업자(Worker)**: **Haiku 5.5 (`claude-haiku-5-5`)**와 **MCode(`minimax-code`)**. 모든 실제 작업은 Orca 워커가 수행한다.
- **토큰 배분 (30 : 70 비율)**:
  - **MCode (약 70%)**: 핵심 구현·리팩토링·멀티턴 코딩 워커를 전담한다. 워크스페이스에 열린 MCode 터미널이 있으면 `--terminal <핸들>`로 그 창에 큰 작업(통합·병합·빌드·리뷰 등)을 맡기고, 새 워커가 필요하면 `--agent minimax-code`로 시작한다. *(MCode 내에서는 5시간 제한이 없는 `MiniMax-M4`와 오프피크 50% 할인이 적용되는 `DeepSeek-Flash`를 주력으로 활용한다.)*
  - **Claude Pro — Haiku 5.5 (약 30%)**: 지휘자(Opus 5.5)의 5시간 세션 한도를 침범하지 않는 선에서 빠른 코드베이스 탐색, 정밀 포맷팅, 소규모 보조 검증 워커를 맡는다.

## 자동 병렬 오케스트레이션 (필수)

사용자가 작업을 지시하면 별도 요청이 없어도 **자동으로 Orca 멀티 병렬 에이전트 작업**으로 처리한다.

1. 지휘자는 먼저 `orchestration` 스킬을 로드하고 `orca skills get orchestration` 가이드를 따른다.
2. **작업 분해 (30:70 비중 및 Go 플랜 쿼터 최적화)**:
   - 작업을 **최소 3개, 최대 8개**의 독립 Task로 분해한다(소규모 작업은 중복 컨텍스트 소모를 막기 위해 3~4개로 유지하고, 대형 작업은 최대 8개까지 확장한다).
   - 전체 워커 중 **약 70%(예: 4개 중 3개, 6개 중 4~5개)는 MCode**에, **나머지 약 30%(1~2개)는 Haiku 5.5**에 배정한다.
3. 각 워커는 담당 에이전트에 맞춰 다음 옵션으로 시작한다.
   ```text
   # MCode 워커 (전체 작업의 약 70% 배정)
   orca orchestration worker-start --environment local --spec-file <task>.md --worktree new-child --name <이름> --agent minimax-code

   # Haiku 5.5 워커 (전체 작업의 약 30% 배정, 읽기 전용 조사는 --worktree current)
   orca orchestration worker-start --environment local --spec-file <task>.md --worktree current --agent claude --model claude-haiku-5-5
   ```
4. 모든 워커는 한 번의 셸 명령으로 동시에 시작한다(`orca skills get orchestration --reference references/parallel-start.md`의 형식 및 Windows 터미널 호환 구문 사용). 시작 후 턴을 종료하고 Orca가 깨워줄 때까지 폴링하지 않는다.
5. 코드를 수정하는 워커는 `--worktree new-child --name <이름>`으로 각자 브랜치에서 작업하고 커밋하며(푸시 금지), 지휘자가 병합해 푸시한다. 읽기 전용 워커는 `--worktree current`를 쓴다. 어느 경우든 각 Task 스펙에 **수정 가능한 파일 범위를 서로 겹치지 않게** 명시한다. 진행 상황은 `checklist.md`, 결정은 `context-notes.md`에 기록한다.
6. 각 Task 스펙은 자기완결적으로 작성한다: 목표, 변경 내용, 제약, 수정 가능 파일, 완료 증거, 산출물.
7. 모든 워커가 `worker_done`으로 정산되면 지휘자가 결과를 통합·검증하고 Task별로(결과, 증거, 남은 블로커) 사용자에게 보고한다.

## 예외

- 단순 질문·설명 요청처럼 파일 변경이나 실행 작업이 없는 대화는 지휘자가 직접 답한다.
- 사용자가 "단일 에이전트로" 또는 워커 수를 명시하면 그 지시를 우선한다.

## 실행 테스트 PC 제어 규칙 (필수)

- 실행 테스트에서 창 클릭·키 입력·화면 확인·설치 프로그램 조작 같은 PC 제어는 **deskcrew만** 사용한다.
- deskcrew는 PATH에 없으므로 전체 경로 `%LOCALAPPDATA%\deskcrew\bin\deskcrew.exe`로 실행한다.
- deskcrew 외의 PC 제어 프로그램과 도구는 실행 테스트 동안 비활성화한다(사용 금지). 예: MCode `computer_*`(Computer Use), Chrome DevTools MCP/CDP 제어, 브라우저 자동화 도구(인앱 브라우저·browser-use), Orca Computer Use, PowerShell `SendKeys`·UI Automation 제어 스크립트.
- deskcrew의 `--real`은 사용자 포커스와 입력을 빼앗으므로 쓰기 전에 사용자에게 확인받는다.
- 테스트가 끝나면 테스트용으로 띄운 앱과 설치 프로그램 프로세스를 종료한다.
