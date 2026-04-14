import re
import socket
import ctypes

from pyverbs.device import Context, get_device_list
from pyverbs.pd import PD
from pyverbs.cq import CQ
from pyverbs.qp import QP, QPCap, QPInitAttr, QPAttr
from pyverbs.mr import MR
from pyverbs.addr import AHAttr, GID, GlobalRoute
from pyverbs.wr import SendWR, SGE
import pyverbs.enums as e


# ───────────────────────── helpers ──────────────────────────────

def get_valid_gid(ctx):
    for port in [1, 2]:
        for i in range(16):
            try:
                gid = ctx.query_gid(port, i)
                if str(gid) != '0000:0000:0000:0000:0000:0000:0000:0000':
                    return gid, i, port
            except:
                continue
    raise RuntimeError("Valid GID not found.")


def _maps_snapshot():
    """Return the current /proc/self/maps as a frozenset of lines."""
    try:
        with open('/proc/self/maps', 'r') as f:
            return frozenset(f.read().splitlines())
    except Exception:
        return frozenset()


def _find_mr_buf_from_maps(maps_before, expected_size, debug=True):
    """
    After pyverbs MR creation, find the new anonymous rw mapping that
    appeared in /proc/self/maps.  pyverbs internally calls malloc(size)
    which for large sizes uses mmap(MAP_ANONYMOUS|MAP_PRIVATE).  The start
    address of that mapping IS the registered buffer VA (= ibv_mr.addr).

    Returns (start_addr, size) or (None, None).
    """
    try:
        with open('/proc/self/maps', 'r') as f:
            lines_after = f.read().splitlines()
        new_rw = []   # (start, size, line) for all new rw non-exec entries
        for line in lines_after:
            if line in maps_before:
                continue  # not new
            m = re.match(
                r'([0-9a-f]+)-([0-9a-f]+)\s+([rwxsp-]+)',
                line, re.IGNORECASE
            )
            if not m:
                continue
            start = int(m.group(1), 16)
            end   = int(m.group(2), 16)
            perms = m.group(3)
            if 'r' not in perms or 'w' not in perms or 'x' in perms:
                continue
            new_rw.append((start, end - start, line))

        if debug and new_rw:
            print(f"[Client] /proc/maps: {len(new_rw)} new rw mapping(s):")
            for s, sz, ln in new_rw:
                print(f"  {ln}  (size={sz:#x})")

        # Prefer exact or near-exact size match
        best = None
        for start, size, line in new_rw:
            if size < expected_size or size > expected_size + 4 * 1024 * 1024:
                continue
            if best is None or abs(size - expected_size) < abs(best[1] - expected_size):
                best = (start, size)
        if best:
            return best

        # Fallback: largest new mapping (most likely to be the 64 MB buffer)
        if new_rw:
            largest = max(new_rw, key=lambda x: x[1])
            if largest[1] >= expected_size // 2:
                print(f"[Client] /proc/maps: using largest new mapping "
                      f"@ {hex(largest[0])} size={largest[1]:#x}")
                return largest[0], largest[1]
    except Exception as ex:
        print(f"[Client] maps lookup error: {ex}")
    return None, None


def _get_mr_addr_fallback(mr):
    """Best-effort: extract buffer address from pyverbs MR via any available route."""
    # 1) Try well-known integer attributes
    for attr_name in ['address', 'addr', 'buf']:
        v = getattr(mr, attr_name, None)
        if v is None:
            continue
        try:
            vi = int(v)
            if vi > 0x10000:      # must be a plausible user-space address
                return vi
        except (TypeError, ValueError, OverflowError):
            pass

    # 2) Scan ALL attributes for anything that looks like a pointer
    for attr_name in dir(mr):
        if attr_name.startswith('_'):
            continue
        try:
            v = getattr(mr, attr_name)
            if callable(v):
                continue
            vi = int(v)
            if 0x10000 < vi < (1 << 48):   # valid user-space 64-bit range
                return vi
        except Exception:
            pass

    raise RuntimeError("Cannot determine MR buffer address from pyverbs."
                       f" Available attrs: {[a for a in dir(mr) if not a.startswith('_')]}")

# ──────────────── ctypes fallback via ibv_context ops table ─────────────────

class _ibv_sge(ctypes.Structure):
    _fields_ = [('addr',   ctypes.c_uint64),
                ('length', ctypes.c_uint32),
                ('lkey',   ctypes.c_uint32)]


class _ibv_send_wr(ctypes.Structure):
    _pack_ = 8
    _fields_ = [
        ('wr_id',            ctypes.c_uint64),
        ('next',             ctypes.c_void_p),
        ('sg_list',          ctypes.POINTER(_ibv_sge)),
        ('num_sge',          ctypes.c_int),
        ('opcode',           ctypes.c_int),        # IBV_WR_RDMA_WRITE = 1
        ('send_flags',       ctypes.c_uint),        # IBV_SEND_SIGNALED  = 1
        ('imm_data',         ctypes.c_uint32),      # union at offset 36
        ('rdma_remote_addr', ctypes.c_uint64),      # wr.rdma.remote_addr at offset 40
        ('rdma_rkey',        ctypes.c_uint32),      # wr.rdma.rkey        at offset 48
        ('_tail',            ctypes.c_uint8 * 128),
    ]


_QP_PTR_CACHE     = None
_OPS_OFFSET_CACHE = None


def _find_ibv_qp_ptr(qp_obj):
    global _QP_PTR_CACHE
    if _QP_PTR_CACHE is not None:
        return _QP_PTR_CACHE
    qp_num = qp_obj.qp_num
    try:
        size = qp_obj.__sizeof__() + 256
        raw  = ctypes.string_at(id(qp_obj), size)
        for off in range(0, len(raw) - 8, 8):
            candidate = int.from_bytes(raw[off:off + 8], 'little')
            if candidate < 0x10000 or candidate > 0x7fffffffffff:
                continue
            try:
                if ctypes.c_uint32.from_address(candidate + 52).value != qp_num:
                    continue
                state = ctypes.c_int.from_address(candidate + 56).value
                if 0 <= state <= 5:
                    _QP_PTR_CACHE = candidate
                    return candidate
            except Exception:
                continue
    except Exception as ex:
        print(f"[Client] _find_ibv_qp_ptr error: {ex}")
    return None


def _diagnose_memlock():
    """Print kernel settings relevant to MR page pinning (run once)."""
    import resource
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)
        print(f"[Client] RLIMIT_MEMLOCK: soft={soft} hard={hard}")
    except Exception as ex:
        print(f"[Client] RLIMIT_MEMLOCK: {ex}")
    for path in [
        '/proc/self/limits',
        '/sys/fs/cgroup/memory/memory.limit_in_bytes',
        '/sys/fs/cgroup/memory/memory.memsw.limit_in_bytes',
    ]:
        try:
            with open(path) as f:
                content = f.read().strip()
            if 'locked' in content.lower() or path != '/proc/self/limits':
                tag = path.split('/')[-1]
                print(f"[Client] {tag}: {content[:120]}")
        except Exception:
            pass
    try:
        import subprocess
        r = subprocess.run(['ibv_devinfo', '-d', 'rxe0', '-v'],
                          capture_output=True, text=True, timeout=3)
        for line in r.stdout.splitlines():
            if any(k in line for k in ('max_mr', 'mr_size', 'max_sge')):
                print(f"[Client] ibv_devinfo: {line.strip()}")
    except Exception:
        pass


def _ctypes_create_mr(ibv_qp_ptr, data_size):
    """
    Allocate a MMAP'D buffer (MAP_POPULATE) and register it as an MR via
    libibverbs.ibv_reg_mr_iova2, completely bypassing pyverbs MR.

    WHY mmap(MAP_POPULATE)?
      ib_umem_get pins only pages that are PHYSICALLY PRESENT in RAM at
      registration time.  Previous approaches fail:

        (c_char*N)()         → MAP_ANONYMOUS COW zero pages, NOT in RAM
        ctypes.memset(int,0) → unreliable with integer addr; 0x00 write may
                               leave page as shared zero-page (no allocation)
        mlock()              → limited by RLIMIT_MEMLOCK / cgroup lock quota

      mmap(MAP_POPULATE) asks the KERNEL itself to fault-in every page
      during the mmap call — before ibv_reg_mr_iova2 is invoked.  This
      bypasses all user-space and RLIMIT issues and guarantees that
      ib_umem_get can pin the full N bytes.
      - RLIMIT_MEMLOCK limits how much virtual memory can be pinned.

    Fixes applied (all three are necessary):
      1. RLIMIT_MEMLOCK → RLIM_INFINITY (root required; enables full 64MB pin)
      2. ctypes.memset(buf_object, 0xAB, size)
    Returns (buf_keepalive, buf_addr, mr_ptr, lkey) or (None, None, None, None).
    buf_keepalive is a (buf_addr, munmap_fn, data_size) tuple — keep it alive
    until you call _ctypes_dereg_mr + libc.munmap.
    """
    import resource
    libc = ctypes.CDLL('libc.so.6', use_errno=True)
    lib  = ctypes.CDLL('libibverbs.so.1')

    try:
        # ibv_pd* is at offset 16 of ibv_qp
        ibv_pd_ptr = ctypes.c_void_p.from_address(ibv_qp_ptr + 16).value
        if not ibv_pd_ptr:
            print("[Client] _ctypes_create_mr: ibv_pd_ptr is NULL")
            return None, None, None, None

        # ── Step 1: RLIMIT_MEMLOCK → unlimited ───────────────────────────
        try:
            resource.setrlimit(resource.RLIMIT_MEMLOCK,
                               (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
            print("[Client] RLIMIT_MEMLOCK → unlimited")
        except Exception as ex:
            soft, hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)
            print(f"[Client] RLIMIT_MEMLOCK: soft={soft} hard={hard} "
                  f"(set failed: {ex})")

        # ── Step 2: mmap(MAP_POPULATE | MAP_LOCKED) ──────────────────────────
        #   MAP_POPULATE: kernel faults all pages into RAM at mmap time.
        #   MAP_LOCKED:   kernel locks all pages (mmap+mlock), so pages are
        #                 NOT shared COW zero-pages but real dirty pages.
        #   Together they ensure pin_user_pages_fast(FOLL_FAST) can pin ALL
        #   pages.  Without MAP_LOCKED, anonymous COW pages may not be pinnable
        #   by FOLL_FAST even after MAP_POPULATE, leaving only N faulted pages.
        PROT_READ     = 0x1
        PROT_WRITE    = 0x2
        MAP_PRIVATE   = 0x2
        MAP_ANONYMOUS = 0x20
        MAP_POPULATE  = 0x8000   # pre-fault all pages NOW
        MAP_LOCKED    = 0x2000   # lock pages in RAM (mmap+mlock)
        MAP_FLAGS     = MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE | MAP_LOCKED
        MAP_FAILED    = ctypes.c_void_p(-1).value

        libc.mmap.restype  = ctypes.c_void_p
        libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                               ctypes.c_int, ctypes.c_int,
                               ctypes.c_int, ctypes.c_long]
        buf_addr = libc.mmap(None, data_size,
                             PROT_READ | PROT_WRITE, MAP_FLAGS, -1, 0)
        if buf_addr is None or buf_addr == MAP_FAILED:
            errno_val = ctypes.get_errno()
            print(f"[Client] mmap(MAP_POPULATE|MAP_LOCKED) FAILED: errno={errno_val}")
            # fallback: MAP_POPULATE only (no lock)
            buf_addr = libc.mmap(None, data_size,
                                 PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE,
                                 -1, 0)
            if buf_addr is None or buf_addr == MAP_FAILED:
                print(f"[Client] mmap fallback also FAILED")
                return None, None, None, None
            print(f"[Client] mmap(MAP_POPULATE only): buf={hex(buf_addr)}")
        else:
            print(f"[Client] mmap(MAP_POPULATE|MAP_LOCKED): buf={hex(buf_addr)}, "
                  f"size={data_size} — pages locked in RAM")

        # Also write non-zero to every page via ctypes array (ensures dirty,
        # non-COW-shared pages that FOLL_FAST can pin reliably)
        buf_arr = (ctypes.c_char * data_size).from_address(buf_addr)
        ctypes.memset(buf_arr, 0xAB, data_size)
        print(f"[Client] Pages written 0xAB ({data_size} bytes) — all dirty, pinnable")

        # Store munmap references for cleanup
        libc.munmap.restype  = ctypes.c_int
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]

        # ── Step 3: Register MR ───────────────────────────────────────────
        IBV_ACCESS_LOCAL_WRITE = 1
        fn = lib.ibv_reg_mr_iova2
        fn.restype  = ctypes.c_void_p
        fn.argtypes = [
            ctypes.c_void_p,  # ibv_pd*
            ctypes.c_void_p,  # addr (VA of buffer)
            ctypes.c_size_t,  # length
            ctypes.c_uint64,  # iova (same as addr)
            ctypes.c_uint,    # access flags
        ]
        mr_ptr = fn(ibv_pd_ptr, ctypes.c_void_p(buf_addr),
                    data_size, buf_addr, IBV_ACCESS_LOCAL_WRITE)
        if not mr_ptr:
            libc.munmap(ctypes.c_void_p(buf_addr), data_size)
            print("[Client] ibv_reg_mr_iova2 returned NULL — MR registration failed")
            return None, None, None, None

        # ibv_mr layout: +0 ctx* +8 pd* +16 addr +24 length +32 handle
        #                +36 lkey +40 rkey
        reg_addr   = ctypes.c_uint64.from_address(mr_ptr + 16).value
        reg_length = ctypes.c_uint64.from_address(mr_ptr + 24).value
        lkey       = ctypes.c_uint32.from_address(mr_ptr + 36).value
        print(f"[Client] ctypes MR: addr={hex(reg_addr)}, "
              f"length={reg_length}, lkey={lkey}")
        if reg_length != data_size:
            print(f"[Client] WARNING: ibv_mr.length={reg_length} "
                  f"!= requested {data_size} — kernel pinned fewer pages!")

        # keepalive tuple: prevents munmap until explicitly cleaned up
        buf_keepalive = (buf_addr, libc, data_size)
        return buf_keepalive, buf_addr, mr_ptr, lkey

    except AttributeError:
        print("[Client] _ctypes_create_mr: ibv_reg_mr_iova2 not found in libibverbs.so.1")
    except Exception as ex:
        print(f"[Client] _ctypes_create_mr: {ex}")
    return None, None, None, None


def _ctypes_dereg_mr(mr_ptr):
    """Deregister a ctypes MR to allow PD cleanup (avoids EBUSY)."""
    if not mr_ptr:
        return
    try:
        lib = ctypes.CDLL('libibverbs.so.1')
        fn = lib.ibv_dereg_mr
        fn.restype  = ctypes.c_int
        fn.argtypes = [ctypes.c_void_p]
        ret = fn(mr_ptr)
        if ret != 0:
            print(f"[Client] ibv_dereg_mr returned {ret}")
    except Exception as ex:
        print(f"[Client] _ctypes_dereg_mr: {ex}")


_PostSendFn = ctypes.CFUNCTYPE(ctypes.c_int,
                               ctypes.c_void_p,
                               ctypes.c_void_p,
                               ctypes.c_void_p)


def _ctypes_post_rdma_write(qp, local_addr, lkey, remote_addr, remote_rkey,
                             length, verbose=False):
    global _OPS_OFFSET_CACHE

    ibv_qp_ptr = _find_ibv_qp_ptr(qp)
    if ibv_qp_ptr is None:
        raise RuntimeError("ctypes: ibv_qp* not found.")

    ibv_context_ptr = ctypes.c_ulong.from_address(ibv_qp_ptr).value

    sge = _ibv_sge(addr=local_addr, length=length, lkey=lkey)
    wr  = _ibv_send_wr(
        wr_id=1, next=None, sg_list=ctypes.pointer(sge),
        num_sge=1, opcode=1, send_flags=1,
        imm_data=0, rdma_remote_addr=remote_addr, rdma_rkey=remote_rkey,
    )
    bad_wr = ctypes.c_void_p(None)

    import time

    def _call_post_send(fn_addr):
        """Call ibv_post_send with retry on ENOMEM(12)/EAGAIN(11)."""
        fn = _PostSendFn(fn_addr)
        for attempt in range(20):
            ret = fn(ibv_qp_ptr, ctypes.addressof(wr), ctypes.addressof(bad_wr))
            if ret == 0:
                return True
            if ret in (11, 12):  # EAGAIN / ENOMEM: rxe temporarily full
                wait = 0.01 * (2 ** min(attempt, 4))  # 10ms..160ms
                if verbose or attempt == 0:
                    print(f"[Client]   post_send ENOMEM/EAGAIN (ret={ret}), "
                          f"retry {attempt+1}/20 in {wait*1000:.0f}ms")
                time.sleep(wait)
                continue
            raise RuntimeError(f"ibv_post_send returned {ret}")
        raise RuntimeError("ibv_post_send: ENOMEM persists after 20 retries")

    if _OPS_OFFSET_CACHE is not None:
        fn_addr = ctypes.c_ulong.from_address(
            ibv_context_ptr + 8 + _OPS_OFFSET_CACHE).value
        return _call_post_send(fn_addr)

    for ops_offset in [200, 192, 208, 184, 216, 176, 224]:
        fn_addr = ctypes.c_ulong.from_address(
            ibv_context_ptr + 8 + ops_offset).value
        if fn_addr == 0 or fn_addr < 0x10000:
            continue
        if verbose:
            print(f"[Client] Probing ops+{ops_offset} → fn={hex(fn_addr)}")
        try:
            ret_ok = _call_post_send(fn_addr)
            if ret_ok:
                _OPS_OFFSET_CACHE = ops_offset
                if verbose:
                    print(f"[Client] ops+{ops_offset} confirmed.")
                return True
        except RuntimeError as ex:
            if 'returned' in str(ex):   # non-retryable error, try next offset
                if verbose:
                    print(f"[Client]   ops+{ops_offset}: {ex}")
            else:
                raise
        except Exception as ex:
            if verbose:
                print(f"[Client]   ops+{ops_offset} ex: {ex}")

    raise RuntimeError("ctypes: no valid post_send found.")


# ──────────────── SendWR pyverbs path (best-effort) ──────────────────────

def _pyverbs_post_rdma_write(qp, sge, remote_addr, remote_rkey):
    def rdma_set(w):
        if hasattr(w, 'set_wr_rdma'):
            w.set_wr_rdma(remote_addr, remote_rkey)
        elif hasattr(w, 'set_rdma'):
            w.set_rdma(remote_addr, remote_rkey)
        else:
            raise RuntimeError("No set_wr_rdma / set_rdma")

    try:
        wr = object.__new__(SendWR)
        wr.num_sge = 1; wr.sg_list = [sge]
        wr.opcode = e.IBV_WR_RDMA_WRITE; wr.wr_id = 1
        wr.send_flags = e.IBV_SEND_SIGNALED
        rdma_set(wr)
        qp.post_send(wr)
        return
    except Exception:
        pass

    for args, kwargs in [
        ((),        {'num_sge': 1, 'sg_list': [sge]}),
        ((1, [sge]), {}), (([sge], 1), {}), (([sge],), {}),
        ((),        {'sge': sge}),          ((sge,),    {}),
    ]:
        try:
            wr = SendWR(*args, **kwargs)
            wr.opcode = e.IBV_WR_RDMA_WRITE; wr.wr_id = 1
            wr.send_flags = e.IBV_SEND_SIGNALED
            rdma_set(wr)
            qp.post_send(wr)
            return
        except Exception:
            pass

    raise RuntimeError("All pyverbs SendWR forms failed.")


# ─────────────────────────── poll helper ─────────────────────────────────

WC_STATUS_NAMES = {
    0: 'SUCCESS',          1: 'LOC_LEN_ERR',       2: 'LOC_QP_OP_ERR',
    3: 'LOC_EEC_OP_ERR',   4: 'LOC_PROT_ERR',      5: 'WR_FLUSH_ERR',
    6: 'MW_BIND_ERR',      7: 'BAD_RESP_ERR',       8: 'LOC_ACCESS_ERR',
    9: 'REM_INV_REQ_ERR', 10: 'REM_ACCESS_ERR',    11: 'REM_OP_ERR',
   12: 'RETRY_EXC_ERR',   13: 'RNR_RETRY_EXC_ERR', 14: 'LOC_RDD_VIOL_ERR',
}


def _poll_one(cq, max_iter=300000):
    for _ in range(max_iter):
        res = cq.poll(num_entries=1)
        if not res:
            continue
        wc0 = res[0]
        if hasattr(wc0, 'status'):
            code = wc0.status
            return (code == e.IBV_WC_SUCCESS), code
        elif isinstance(wc0, int):
            return (wc0 == 0), wc0
        else:
            return False, repr(wc0)
    return False, 'TIMEOUT'


# ──────────────────────────── main ──────────────────────────────

def run_client(server_ip, data_size=4096):
    global _QP_PTR_CACHE, _OPS_OFFSET_CACHE
    _QP_PTR_CACHE = _OPS_OFFSET_CACHE = None

    try:
        dev_list   = get_device_list()
        dev_names  = [d.name.decode() for d in dev_list]
        target_dev = 'rxe0' if 'rxe0' in dev_names else (dev_names[0] if dev_names else None)
        if not target_dev:
            print("[Client] Error: No RDMA devices found.")
            return
        print(f"[Client] Using device: {target_dev}")

        ctx = Context(name=target_dev)
        pd  = PD(ctx)
        cq  = CQ(ctx, 32)

        ia = QPInitAttr()
        ia.qp_type = e.IBV_QPT_RC
        if hasattr(ia, 'send_cq'):
            ia.send_cq, ia.recv_cq = cq, cq
        else:
            ia.scq, ia.rcq = cq, cq
        ia.cap = QPCap(max_send_wr=16, max_recv_wr=4, max_send_sge=1, max_recv_sge=1)
        qp = QP(pd, ia)

        # ── Allocate MR for the entire payload ───────────────────
        # Print kernel limits so we can diagnose pinning issues
        _diagnose_memlock()

        base_msg = "RDMA WRITE BY VETERAN - "
        full_msg = (base_msg * ((data_size // len(base_msg)) + 1))[:data_size]
        full_bytes = full_msg.encode('utf-8', errors='replace')[:data_size]

        # Warm up ibv_qp* scan (QP just created, state=RESET=0 is valid)
        ibv_qp_ptr_early = _find_ibv_qp_ptr(qp)

        buf_keepalive = None   # (buf_addr_int, libc, data_size) for mmap'd buffer
        mr            = None   # pyverbs MR (fallback only)
        mr_lkey       = None
        _mr_ptr       = None

        if ibv_qp_ptr_early is not None:
            buf_keepalive, mr_addr, _mr_ptr, mr_lkey = \
                _ctypes_create_mr(ibv_qp_ptr_early, data_size)
            if buf_keepalive is not None:
                # Write payload into the mmap'd buffer (buf_addr is an integer)
                ctypes.memmove(mr_addr, full_bytes, len(full_bytes))


        if buf_keepalive is None:
            # Fallback: pyverbs MR (may have wrong length in kernel)
            print("[Client] ctypes MR failed, falling back to pyverbs MR")
            maps_before = _maps_snapshot()
            mr = MR(pd, data_size, e.IBV_ACCESS_LOCAL_WRITE)
            mr.write(full_msg, data_size)
            mr_addr  = _get_mr_addr_fallback(mr)
            mr_lkey  = mr.lkey
            maps_addr, _ = _find_mr_buf_from_maps(maps_before, data_size,
                                                   debug=False)
            if maps_addr is not None and maps_addr != mr_addr:
                print(f"[Client] /proc/maps: mmap_start={hex(maps_addr)} "
                      f"(offset from mr.address: {mr_addr - maps_addr:+d} bytes)")
            print(f"[Client] pyverbs MR: addr={hex(mr_addr)}, "
                  f"lkey={mr_lkey}, size={data_size}")


        # ── TCP handshake ────────────────────────────────────────
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        print(f"[Client] Connecting to {server_ip}:18515 …")
        sock.connect((server_ip, 18515))

        data = sock.recv(1024).decode()
        if not data:
            print("[Client] Error: empty data from server.")
            return
        server_info = data.split(',')
        print(f"[Client] Server info: {server_info}")
        if len(server_info) < 4:
            print(f"[Client] Error: malformed server info: {data}")
            return

        server_gid  = GID(server_info[0].strip())
        server_qpn  = int(server_info[1])
        remote_addr = int(server_info[2])
        remote_rkey = int(server_info[3])

        local_gid, gid_idx, port_num = get_valid_gid(ctx)
        sock.sendall(f"{str(local_gid)},{qp.qp_num}".encode())

        # ── QP state machine ─────────────────────────────────────
        attr = QPAttr()
        attr.qp_state        = e.IBV_QPS_INIT
        attr.port_num        = port_num
        attr.qp_access_flags = e.IBV_ACCESS_LOCAL_WRITE
        qp.to_init(attr)

        attr = QPAttr()
        attr.qp_state           = e.IBV_QPS_RTR
        # IBV_MTU_1024: safe for standard Ethernet (MTU 1500).
        # Use IBV_MTU_4096 only with jumbo frames (MTU ≥ 4200).
        attr.path_mtu           = e.IBV_MTU_1024
        attr.dest_qp_num        = server_qpn
        attr.rq_psn             = 0
        attr.max_dest_rd_atomic = 1
        attr.min_rnr_timer      = 12
        attr.ah_attr = AHAttr(
            port_num=port_num, is_global=1,
            gr=GlobalRoute(dgid=server_gid, sgid_index=gid_idx)
        )
        qp.to_rtr(attr)

        attr = QPAttr()
        attr.qp_state      = e.IBV_QPS_RTS
        attr.timeout       = 14
        attr.retry_cnt     = 7
        attr.sq_psn        = 0
        attr.max_rd_atomic = 1
        qp.to_rts(attr)

        # ── Sequential RDMA Write (1 WR at a time) ───────────────
        # Single large MR (retained throughout) → mr_addr + off for each chunk.
        # No del/recreate → no address oscillation problem.
        #
        # RDMA_WRITE_ONLY opcode is generated only when the WR payload fits
        # in a single IB packet (payload ≤ path_mtu = 1024 bytes).  With
        # CHUNK > MTU, rxe splits the WR into FIRST + MIDDLE... + LAST.
        # So: CHUNK must be ≤ 1024 to see RDMA_WRITE_ONLY in wireshark.
        CHUNK   = 1024               # = MTU → 1 packet/WR → RDMA_WRITE_ONLY
        offsets = list(range(0, data_size, CHUNK))
        n_total = len(offsets)
        PROG_EVERY = max(1, n_total // 8)   # progress line every 1/8 of total
        print(f"[Client] {n_total} WR(s) × {CHUNK} B (1 pkt each = RDMA_WRITE_ONLY)")
        print(f"[Client] local_base={hex(mr_addr)} → remote_base={hex(remote_addr)}")

        use_ctypes_only = False
        first_ctypes    = True
        total_ok = total_bad = 0

        for idx, off in enumerate(offsets):
            chunk_len = min(CHUNK, data_size - off)
            local_a   = mr_addr + off
            remote_a  = remote_addr + off

            if use_ctypes_only:
                _ctypes_post_rdma_write(
                    qp, local_a, mr_lkey, remote_a, remote_rkey, chunk_len,
                    verbose=first_ctypes
                )
                first_ctypes = False
            else:
                try:
                    sge = SGE(addr=local_a, length=chunk_len, lkey=mr_lkey)
                    _pyverbs_post_rdma_write(qp, sge, remote_a, remote_rkey)
                except Exception as ex:
                    if idx == 0:
                        print(f"[Client] pyverbs path failed (→ ctypes): {ex}")
                    use_ctypes_only = True
                    _ctypes_post_rdma_write(
                        qp, local_a, mr_lkey, remote_a, remote_rkey, chunk_len,
                        verbose=first_ctypes
                    )
                    first_ctypes = False

            is_ok, code = _poll_one(cq)
            if is_ok:
                total_ok += 1
            else:
                total_bad += 1
                if total_bad <= 5:   # only print first 5 to avoid 65k-line spam
                    name = WC_STATUS_NAMES.get(code, f'UNKNOWN({code})')
                    print(f"[Client] ✗ WR {idx+1}/{n_total} FAILED: "
                          f"status={code} ({name}), off={hex(off)}, "
                          f"local={hex(local_a)}, remote={hex(remote_a)}")
                elif total_bad == 6:
                    print(f"[Client] (suppressing further per-WR failure output)")

            if (idx + 1) % PROG_EVERY == 0 or idx == n_total - 1:
                pct = (idx + 1) * 100 // n_total
                print(f"[Client] Progress: {idx+1}/{n_total} ({pct}%) "
                      f"ok={total_ok} fail={total_bad}")


        if total_ok == n_total:
            print(f"[Client] ✓ SUCCESS! {total_ok}/{n_total} WRs, {data_size} bytes sent.")
            sock.sendall(b"DONE")
        else:
            print(f"[Client] ✗ FAIL. {total_ok}/{n_total} completions OK.")

        sock.close()

        # Deregister ctypes MR then munmap the buffer (prevents EBUSY on PD destroy)
        if _mr_ptr:
            _ctypes_dereg_mr(_mr_ptr)
        if buf_keepalive is not None:
            _buf_int, _libc, _sz = buf_keepalive
            _libc.munmap(ctypes.c_void_p(_buf_int), _sz)
            print("[Client] mmap buffer released")

    except Exception as ex:
        print(f"[Client] Fatal error: {ex}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    import sys
    ip        = sys.argv[1] if len(sys.argv) > 1 else '192.168.47.138'
    data_size = int(sys.argv[2]) if len(sys.argv) > 2 else 4096
    run_client(ip, data_size)