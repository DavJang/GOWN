# GOWN watchdog (실험 검증 구성)

`gown_policy_watchdog`는 bpftime `comm_policy`의 키와 `action` 값을 감시한다. `hit_count`는 정상 트래픽에서 바뀌므로 비교하지 않는다. `gown_prologue_watchdog`는 로더가 실제로 부착한 PMD 후크의 첫 8바이트를 감시한다. 두 프로그램은 대상 dperf와 별도 프로세스이며 통신 패킷의 critical path에 들어가지 않는다.

## 시작 순서

1. 대상 테넌트를 호스트가 제어하는 gate에서 대기시킨다. 호스트 로더가 그 PID에 정책과 후크를 부착한다.
2. **테넌트에 공유 메모리 쓰기 권한을 주기 전에** root가 `BPFTIME_GLOBAL_SHM_NAME=<name> ./gown_policy_watchdog <PID>`를 실행하고 `POLICY_READY`를 확인한다. 이후 테넌트를 시작한다.
3. 로더 로그에서 실제 부착한 PMD ELF offset과 심볼을 `0x<offset> <symbol>` 한 줄씩 manifest로 만들고 root가 `./gown_prologue_watchdog <PID> <executable> <manifest>`를 실행한다. `READY`를 확인한 뒤 시험 트래픽을 시작한다.
4. 두 감시기의 `POLICY_READY`, `READY`를 확인한 뒤 시험 트래픽을 시작한다. 대상의 정상 종료는 `POLICY_TARGET_EXIT`, `TARGET_EXIT`로 기록된다.

정책 감시의 기존 키 `action` 변경은 nominal 1 ms 간격으로 확인한다. 맵 키 추가·삭제는 정상 종료와 구별하려고 pidfd 종료를 최대 1초 확인한 뒤 대상이 계속 살아 있으면 종료한다. 코드 감시는 nominal 2 ms 간격으로 22개 후크를 한 번의 `process_vm_readv`로 읽는다. 코드가 읽히지 않는 경우에는 정상 종료 여부를 최대 1초 확인한다. 이 대기 동안 구조 변경 감지는 늦을 수 있다.

`python3 build_gown_watchdog.py`는 현재 서버의 `/home/sungwoo/bpftime/build` 산출물로 두 실행 파일을 다시 만든다. 일반 계정 통합 시험 및 증거는 `/home/sungwoo/GOWN/gown_unpriv_20260922_2105/`에 있다.

## 현재 범위

이번 워치독은 영구적인 정책 맵 변경·삭제와 부착된 코드 prologue 변조를 감지한다. 워치독 자체가 종료하면 테넌트를 종료시키는 감시는 없다. 한 번의 폴링 사이에 변경하고 되돌리는 공격과 bpftime 공유 메모리의 다른 구조 변경을 빠짐없이 막는 보안 경계는 아직 아니다. 공유 메모리 쓰기 권한을 가진 테넌트가 변경 직후 감시 전에 패킷을 처리할 수도 있다. 기본 배포 런처가 두 프로세스를 자동으로 시작하는 기능도 아직 없다.
