# RDMA Write-Only Transfer

64 MB RDMA Write 전송을 Soft-RoCE(rxe) 환경에서 안정적으로 수행하는 Python 구현체입니다.  
pyverbs의 버전 비호환 문제를 ctypes로 우회하고, 커널 수준의 페이지 핀 문제를 `MAP_LOCKED`로 해결합니다.

---

## 파일 구조

```
rdma-write-only/
├── rdma_client.py   # RDMA Write 송신 (클라이언트)
├── rdma_server.py   # RDMA Write 수신 (서버)
└── README.md
```

---

## 요구사항

| 항목 | 내용 |
|---|---|
| OS | Linux (Ubuntu 20.04 / 22.04 권장) |
| 커널 | 5.4 이상 (Soft-RoCE rxe 포함) |
| Python | 3.8 이상 |
| 라이브러리 | `pyverbs`, `libibverbs-dev`, `rdma-core` |
| 네트워크 | Soft-RoCE 또는 실제 InfiniBand/RoCE NIC |
| 권한 | root (MAP_LOCKED, RLIMIT_MEMLOCK unlimited 설정 필요) |

### Soft-RoCE(rxe) 설정

```bash
modprobe rdma_rxe
rdma link add rxe0 type rxe netdev eth0   # eth0를 실제 인터페이스로 변경
ibv_devinfo                               # rxe0 장치 확인
```

---

## 실행 방법

### 서버 먼저 실행

```bash
python3 rdma_server.py <MR_SIZE_BYTES>
# 예: python3 rdma_server.py 67108864
```

### 클라이언트 실행

```bash
python3 rdma_client.py <SERVER_IP> <DATA_SIZE_BYTES>
# 예: python3 rdma_client.py 192.168.47.138 67108864
```

### 출력 예시 (정상)

```
# 서버
[Server] mmap(MAP_POPULATE|MAP_LOCKED): buf=0x7f..., size=67108864 — pages locked in RAM
[Server] Pages written 0xAB — all dirty and pinnable
[Server] ctypes MR: addr=0x7f..., length=67108864, lkey=..., rkey=...
[Server] QP ready. Waiting for RDMA Writes...
[Server] Received 67108864 bytes. Preview: 'RDMA WRITE BY VETERAN - ...'

# 클라이언트
[Client] mmap(MAP_POPULATE|MAP_LOCKED): buf=0x7f..., size=67108864 — pages locked in RAM
[Client] Pages written 0xAB (67108864 bytes) — all dirty, pinnable
[Client] ctypes MR: addr=0x7f..., length=67108864, lkey=...
[Client] 65536 WR(s) × 1024 B (1 pkt each = RDMA_WRITE_ONLY)
[Client] ✓ SUCCESS! 65536/65536 WRs, 67108864 bytes sent.
```

---

## 아키텍처 개요

```
┌─────────────────────────────────────────────────────────────┐
│ rdma_client.py                                               │
│  ┌─────────────────┐    TCP handshake    ┌────────────────┐ │
│  │  pyverbs infra  │ ◄────────────────── │ rdma_server.py │ │
│  │ (ctx, pd, cq,   │ ────────────────── ►│                │ │
│  │  qp, RC QP)     │  GID/QPN/rkey/addr  │ (ctx,pd,cq,qp) │ │
│  └────────┬────────┘                    └───────┬────────┘ │
│           │ ibv_qp* scan                        │           │
│           ▼                                     │           │
│  ┌─────────────────────────┐         ┌──────────▼─────────┐ │
│  │  _ctypes_create_mr()    │         │ _ctypes_create_mr  │ │
│  │  mmap(MAP_POPULATE      │         │ _mmap()            │ │
│  │       |MAP_LOCKED)      │         │ (same technique)   │ │
│  │  memset(0xAB, 64MB)     │         └──────────┬─────────┘ │
│  │  ibv_reg_mr_iova2()     │                    │ rkey       │
│  └────────┬────────────────┘                    │           │
│           │ lkey                                │           │
│           ▼                                     ▼           │
│  ┌────────────────────────────────────────────────────────┐ │
│  │  65536 × ibv_post_send (RDMA_WRITE_ONLY, 1024 B each) │ │
│  │   → ctypes ops+200 function pointer (pyverbs 우회)      │ │
│  └────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

### 데이터 전송 흐름

| 단계 | 내용 |
|---|---|
| 1. 버퍼 할당 | `mmap(MAP_POPULATE\|MAP_LOCKED)` + `memset(0xAB)` |
| 2. MR 등록 | `ibv_reg_mr_iova2()` ctypes 직접 호출 |
| 3. TCP 핸드셰이크 | GID, QPN, MR주소, rkey 교환 |
| 4. QP 연결 | RESET → INIT → RTR → RTS |
| 5. RDMA Write | 65536개 WR × 1024 B = `RDMA_WRITE_ONLY` 각 1 패킷 |
| 6. 완료 polling | pyverbs `cq.poll()` → ctypes fallback |
| 7. 정리 | `ibv_dereg_mr` + `munmap` |

---

## 핵심 기술 결정

### 1. pyverbs 대신 ctypes 직접 호출

**문제**: pyverbs의 `SendWR`, `ibv_post_send` API가 버전에 따라 생성자 인터페이스가 달라 모든 버전에서 동작이 보장되지 않음.

**해결**: `ibv_context->ops[+200]` 함수 포인터를 직접 찾아 ctypes로 호출.

```python
# ibv_post_send는 libibverbs.so에 export되지 않는 static inline 함수
# → ibv_context.ops 테이블의 post_send 포인터를 찾아 직접 호출
fn = ctypes.CFUNCTYPE(...)(ops_ptr + offset)
fn(ibv_qp_ptr, wr_ptr, bad_wr_ptr)
```

### 2. MAP_LOCKED + memset(0xAB)로 MR 전체 핀

**문제**: `LOC_LEN_ERR` — rxe가 `rxe_mr_copy()`에서 umem 페이지 수를 체크할 때 실제 핀된 페이지 수를 초과하면 오류 발생.

**원인 규명 과정**:

| 시도 | 성공 WR 수 | 커널 핀 페이지 | 이유 |
|---|---|---|---|
| pyverbs MR | 3 | ~1 page | malloc → MAP_ANONYMOUS, 페이지 미폴트 |
| ctypes (no prefault) | 4 | 1 page | 첫 페이지만 Python이 터치 |
| ctypes + `memset(0x00)` | 8 | 2 pages | 0x00 쓰기는 COW zero-page 최적화로 skip |
| ctypes + `MAP_POPULATE` | 13~20 | 3~5 pages | 폴트인 되지만 COW 상태 → FOLL_FAST skip |
| **MAP_POPULATE\|MAP_LOCKED + memset(0xAB)** | **65536** | **16384 pages** | ✓ |

**핵심 메커니즘**:

```
pin_user_pages_fast(FOLL_FAST)
  ↓
FOLL_FAST는 COW(Copy-On-Write) 상태인 anonymous 페이지를 건너뜀
  ↓
MAP_LOCKED: mmap 시점에 커널이 실제 물리 페이지 할당 (mlock 효과)
memset(0xAB): dirty 플래그 설정 → COW 해제, 진짜 private 페이지
  ↓
FOLL_FAST가 모든 16384개 페이지를 정상 핀
  ↓
ib_umem_get: 64MB 전체 핀 성공
```

```python
MAP_POPULATE = 0x8000
MAP_LOCKED   = 0x2000

buf_addr = libc.mmap(None, size,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE | MAP_LOCKED,
                     -1, 0)
buf_arr = (ctypes.c_char * size).from_address(buf_addr)
ctypes.memset(buf_arr, 0xAB, size)   # 반드시 ctypes 객체로 전달 (integer X)
```

### 3. ibv_mr 구조체 직접 파싱

pyverbs가 반환하는 MR 주소가 부정확한 경우를 위해 `ibv_mr` C 구조체를 직접 읽음:

```c
struct ibv_mr {
    struct ibv_context *context;  // +0  (8 bytes)
    struct ibv_pd      *pd;       // +8  (8 bytes)
    void               *addr;     // +16 (8 bytes) ← MR 시작 주소
    size_t              length;   // +24 (8 bytes) ← 등록된 크기
    uint32_t            handle;   // +32 (4 bytes)
    uint32_t            lkey;     // +36 (4 bytes) ← 로컬 키
    uint32_t            rkey;     // +40 (4 bytes) ← 원격 키
};
```

### 4. MTU=1024 B 고정 → RDMA_WRITE_ONLY 1패킷

```python
CHUNK = 1024  # rxe MTU

# CHUNK == MTU이면 항상 RDMA_WRITE_ONLY (분할 없음)
# CHUNK > MTU이면 FIRST + MIDDLE(s) + LAST → 복잡한 패킷 분할
```

### 5. ibv_dereg_mr + munmap 명시적 정리

pyverbs PD 소멸 시 `EBUSY` 방지를 위해 ctypes MR을 직접 해제:

```python
# at cleanup:
ibv_dereg_mr(mr_ptr)               # MR 해제 (PD 직전에)
libc.munmap(buf_addr, data_size)   # mmap 버퍼 해제
```

---

## 트러블슈팅

### LOC_LEN_ERR (status=1) 반복 발생

| 체크 항목 | 확인 명령 |
|---|---|
| MR 등록 길이 확인 | 클라이언트/서버 출력에서 `ctypes MR: length=67108864` 확인 |
| RLIMIT_MEMLOCK | `cat /proc/self/limits \| grep locked` |
| cgroup 메모리 제한 | `cat /sys/fs/cgroup/memory/memory.limit_in_bytes` |
| rxe 디바이스 정보 | `ibv_devinfo -d rxe0 -v` |
| MAP_LOCKED 실패 | errno=12(ENOMEM)이면 가용 RAM 부족, 데이터 크기 줄이기 |

### pyverbs path failed → ctypes

정상 동작입니다. pyverbs `SendWR` 생성자의 버전 비호환으로 항상 ctypes 경로를 사용합니다.

```
[Client] pyverbs path failed (→ ctypes): All pyverbs SendWR forms failed.
[Client] Probing ops+200 → fn=0x...
[Client] ops+200 confirmed.   ← 이 메시지가 나오면 정상
```

### ops+200 probe 실패

실제 Mellanox/ConnectX 하드웨어에서는 ops 오프셋이 다를 수 있음. 브루트포스 탐색 범위를 늘리거나 하드웨어별 오프셋을 별도 확인 필요.

### ibv_reg_mr_iova2 not found

rdma-core 버전이 너무 낮은 경우 (v17 미만). `ibv_reg_mr` fallback 시도 또는 rdma-core 업그레이드:

```bash
apt install rdma-core libibverbs-dev
```

---

## 설계 원칙

- **단일 대형 MR**: 전체 payload를 하나의 MR로 등록. 슬라이딩 MR은 주소 오실레이션을 유발함.
- **순차 전송(sequential)**: WR 1개 post → poll → 다음 WR. 파이프라인이나 배치는 CQ 오버플로우 위험.
- **하이브리드 fallback**: ctypes MR 등록 실패 시 pyverbs MR로 자동 전환.
- **명시적 자원 해제**: `ibv_dereg_mr` → `munmap` 순서로 정리. 반대 순서는 EBUSY 유발.

---

## 환경 제약사항

| 환경 | 상태 | 비고 |
|---|---|---|
| Soft-RoCE (rxe0) 컨테이너 | ✅ 검증됨 | containerlab 환경 포함 |
| Soft-RoCE 베어메탈 | ✅ 예상 동작 | |
| Mellanox ConnectX | ⚠️ 미검증 | ops 오프셋 탐색 필요 |
| non-root 실행 | ❌ 미지원 | MAP_LOCKED, RLIMIT_MEMLOCK 설정에 root 필요 |
