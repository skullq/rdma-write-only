import socket
import ctypes
import ctypes.util
import resource
from pyverbs.device import Context, get_device_list
from pyverbs.pd import PD
from pyverbs.cq import CQ
from pyverbs.qp import QP, QPCap, QPInitAttr, QPAttr
from pyverbs.addr import AHAttr, GID, GlobalRoute
import pyverbs.enums as e


# ─── ctypes MR helpers (same technique as client) ─────────────────────────────

class _ibv_sge(ctypes.Structure):
    _fields_ = [('addr', ctypes.c_uint64),
                ('length', ctypes.c_uint32),
                ('lkey', ctypes.c_uint32)]


def _find_ibv_qp_ptr(qp_obj):
    """Scan pyverbs QP object for the underlying ibv_qp* pointer."""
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
                    return candidate
            except Exception:
                continue
    except Exception as ex:
        print(f"[Server] _find_ibv_qp_ptr error: {ex}")
    return None


def _ctypes_create_mr_mmap(ibv_qp_ptr, data_size):
    """
    Allocate buffer via mmap(MAP_POPULATE) and register MR directly via
    libibverbs.ibv_reg_mr_iova2.

    MAP_POPULATE tells the kernel to fault ALL pages into physical RAM during
    the mmap call, so ib_umem_get can pin the entire region.  Without this,
    pyverbs MR registers only a small fraction of pages (≈ 13 KB) because
    the MAP_ANONYMOUS buffer is COW-backed by zero-pages that haven't been
    brought into physical memory yet.

    Returns (buf_keepalive, buf_addr, mr_ptr, lkey, rkey)
    or (None, None, None, None, None) on failure.
    """
    libc = ctypes.CDLL('libc.so.6', use_errno=True)
    lib  = ctypes.CDLL('libibverbs.so.1')

    try:
        # Set RLIMIT_MEMLOCK to unlimited
        try:
            resource.setrlimit(resource.RLIMIT_MEMLOCK,
                               (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
        except Exception as ex:
            print(f"[Server] RLIMIT_MEMLOCK: could not set unlimited ({ex})")

        # ibv_pd* is at offset 16 of ibv_qp
        ibv_pd_ptr = ctypes.c_void_p.from_address(ibv_qp_ptr + 16).value
        if not ibv_pd_ptr:
            print("[Server] _ctypes_create_mr_mmap: ibv_pd_ptr is NULL")
            return None, None, None, None, None

        # mmap(MAP_POPULATE | MAP_LOCKED): kernel pre-faults AND locks all pages
        # MAP_LOCKED ensures pages are real dirty pages (not COW shared zero-pages)
        # so pin_user_pages_fast(FOLL_FAST) can pin all of them reliably.
        PROT_READ     = 0x1
        PROT_WRITE    = 0x2
        MAP_PRIVATE   = 0x2
        MAP_ANONYMOUS = 0x20
        MAP_POPULATE  = 0x8000
        MAP_LOCKED    = 0x2000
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
            print(f"[Server] mmap(MAP_POPULATE|MAP_LOCKED) FAILED: errno={errno_val}")
            # fallback: MAP_POPULATE only
            buf_addr = libc.mmap(None, data_size,
                                 PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE,
                                 -1, 0)
            if buf_addr is None or buf_addr == MAP_FAILED:
                print(f"[Server] mmap fallback also FAILED")
                return None, None, None, None, None
            print(f"[Server] mmap(MAP_POPULATE only): buf={hex(buf_addr)}")
        else:
            print(f"[Server] mmap(MAP_POPULATE|MAP_LOCKED): buf={hex(buf_addr)}, "
                  f"size={data_size} — pages locked in RAM")

        # Write non-zero to all pages via ctypes array to ensure dirty pages
        buf_arr = (ctypes.c_char * data_size).from_address(buf_addr)
        ctypes.memset(buf_arr, 0xAB, data_size)
        print(f"[Server] Pages written 0xAB — all dirty and pinnable")

        libc.munmap.restype  = ctypes.c_int
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]

        # ibv_reg_mr_iova2(pd, addr, length, iova, access)
        IBV_ACCESS_LOCAL_WRITE  = 1
        IBV_ACCESS_REMOTE_WRITE = 2
        access = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE

        fn = lib.ibv_reg_mr_iova2
        fn.restype  = ctypes.c_void_p
        fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                       ctypes.c_uint64, ctypes.c_uint]
        mr_ptr = fn(ibv_pd_ptr, ctypes.c_void_p(buf_addr),
                    data_size, buf_addr, access)
        if not mr_ptr:
            libc.munmap(ctypes.c_void_p(buf_addr), data_size)
            print("[Server] ibv_reg_mr_iova2 returned NULL")
            return None, None, None, None, None

        # ibv_mr: +0 ctx* +8 pd* +16 addr +24 length +32 handle +36 lkey +40 rkey
        reg_addr   = ctypes.c_uint64.from_address(mr_ptr + 16).value
        reg_length = ctypes.c_uint64.from_address(mr_ptr + 24).value
        lkey       = ctypes.c_uint32.from_address(mr_ptr + 36).value
        rkey       = ctypes.c_uint32.from_address(mr_ptr + 40).value
        print(f"[Server] ctypes MR: addr={hex(reg_addr)}, "
              f"length={reg_length}, lkey={lkey}, rkey={rkey}")
        if reg_length != data_size:
            print(f"[Server] WARNING: registered length {reg_length} "
                  f"!= requested {data_size}")

        buf_keepalive = (buf_addr, libc, data_size)
        return buf_keepalive, buf_addr, mr_ptr, lkey, rkey

    except AttributeError:
        print("[Server] ibv_reg_mr_iova2 not found in libibverbs.so.1")
    except Exception as ex:
        print(f"[Server] _ctypes_create_mr_mmap: {ex}")
    return None, None, None, None, None


def _ctypes_dereg_mr(mr_ptr):
    """Call ibv_dereg_mr to avoid EBUSY when PD is destroyed."""
    if not mr_ptr:
        return
    try:
        lib = ctypes.CDLL('libibverbs.so.1')
        fn = lib.ibv_dereg_mr
        fn.restype  = ctypes.c_int
        fn.argtypes = [ctypes.c_void_p]
        fn(mr_ptr)
    except Exception as ex:
        print(f"[Server] _ctypes_dereg_mr: {ex}")


# ─── Main server ───────────────────────────────────────────────────────────────

def get_valid_gid(ctx):
    for port in [1, 2]:
        for i in range(16):
            try:
                gid = ctx.query_gid(port, i)
                if str(gid) != '0000:0000:0000:0000:0000:0000:0000:0000':
                    print(f"[Server] GID {gid} at port={port} idx={i}")
                    return gid, i, port
            except Exception:
                continue
    raise RuntimeError("Valid GID not found.")


def run_server(mr_size=4096):
    buf_keepalive = None
    _mr_ptr       = None

    try:
        dev_list  = get_device_list()
        dev_names = [d.name.decode() for d in dev_list]
        target_dev = 'rxe0' if 'rxe0' in dev_names else (dev_names[0] if dev_names else None)
        if not target_dev:
            print("[Server] Error: No RDMA devices found.")
            return

        print(f"[Server] Using device: {target_dev}")
        ctx = Context(name=target_dev)
        pd  = PD(ctx)
        cq  = CQ(ctx, 100)

        ia = QPInitAttr()
        ia.qp_type = e.IBV_QPT_RC
        if hasattr(ia, 'send_cq'):
            ia.send_cq, ia.recv_cq = cq, cq
        else:
            ia.scq, ia.rcq = cq, cq
        ia.cap = QPCap(max_send_wr=10, max_recv_wr=10,
                       max_send_sge=1, max_recv_sge=1)
        qp = QP(pd, ia)

        # ── Register MR via ctypes + MAP_POPULATE ─────────────────────────
        ibv_qp_ptr = _find_ibv_qp_ptr(qp)
        if ibv_qp_ptr is not None:
            buf_keepalive, mr_addr, _mr_ptr, lkey, rkey = \
                _ctypes_create_mr_mmap(ibv_qp_ptr, mr_size)

        if buf_keepalive is None:
            print("[Server] ctypes MR failed — falling back to pyverbs MR")
            from pyverbs.mr import MR as PyMR
            mr     = PyMR(pd, mr_size, e.IBV_ACCESS_LOCAL_WRITE | e.IBV_ACCESS_REMOTE_WRITE)
            mr_addr = getattr(mr, 'address', None) or getattr(mr, 'buf', 0)
            rkey   = mr.rkey
            print(f"[Server] pyverbs MR: addr={hex(mr_addr)}, rkey={rkey}")

        print(f"[Server] MR ready: addr={hex(mr_addr)}, size={mr_size}, rkey={rkey}")

        # ── TCP handshake ─────────────────────────────────────────────────
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind(('0.0.0.0', 18515))
        server_sock.listen(1)
        print("[Server] Waiting for client on port 18515...")

        conn, addr = server_sock.accept()
        print(f"[Server] Client connected from {addr}")

        local_gid, gid_idx, port_num = get_valid_gid(ctx)

        info = f"{str(local_gid)},{qp.qp_num},{mr_addr},{rkey}"
        conn.sendall(info.encode())
        print(f"[Server] Sent info: GID={local_gid} QPN={qp.qp_num} "
              f"addr={hex(mr_addr)} rkey={rkey}")

        client_data = conn.recv(1024).decode().split(',')
        if not client_data or len(client_data) < 2:
            print("[Server] Received invalid data from client.")
            return

        client_gid = GID(client_data[0].strip())
        client_qpn = int(client_data[1])

        # [INIT]
        attr = QPAttr()
        attr.qp_state        = e.IBV_QPS_INIT
        attr.port_num        = port_num
        attr.qp_access_flags = e.IBV_ACCESS_LOCAL_WRITE | e.IBV_ACCESS_REMOTE_WRITE
        qp.to_init(attr)

        # [RTR]
        attr = QPAttr()
        attr.qp_state           = e.IBV_QPS_RTR
        attr.path_mtu           = e.IBV_MTU_1024
        attr.dest_qp_num        = client_qpn
        attr.rq_psn             = 0
        attr.max_dest_rd_atomic = 1
        attr.min_rnr_timer      = 12
        attr.ah_attr = AHAttr(
            port_num=port_num, is_global=1,
            gr=GlobalRoute(dgid=client_gid, sgid_index=gid_idx)
        )
        qp.to_rtr(attr)

        # [RTS]
        attr = QPAttr()
        attr.qp_state      = e.IBV_QPS_RTS
        attr.timeout       = 14
        attr.retry_cnt     = 7
        attr.sq_psn        = 0
        attr.max_rd_atomic = 1
        qp.to_rts(attr)

        print("[Server] QP ready. Waiting for RDMA Writes...")

        done = conn.recv(10)
        if done:
            # Read from mmap'd buffer
            if buf_keepalive is not None:
                raw  = ctypes.string_at(mr_addr, mr_size)
                text = raw.decode(errors='replace').strip('\x00')
            else:
                raw  = mr.read(mr_size, 0)
                text = raw.decode(errors='replace').strip('\x00')
            preview = text[:120] + ('…' if len(text) > 120 else '')
            print(f"[Server] Received {mr_size} bytes. Preview: '{preview}'")

        conn.close()
        server_sock.close()

    except Exception as ex:
        print(f"[Server] Error: {ex}")
        import traceback
        traceback.print_exc()
    finally:
        _ctypes_dereg_mr(_mr_ptr)
        if buf_keepalive is not None:
            _buf_int, _libc, _sz = buf_keepalive
            _libc.munmap(ctypes.c_void_p(_buf_int), _sz)
            print("[Server] mmap buffer released")


if __name__ == "__main__":
    import sys
    mr_size = int(sys.argv[1]) if len(sys.argv) > 1 else 4096
    run_server(mr_size)