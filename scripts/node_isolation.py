"""Process limits shared by the closed npm and PEP 621 trials."""
import ctypes
import errno
import os
import resource
import socket
import sys


def private_worker(require):
    """Constrain this process and its descendants before npm starts."""
    require(sys.platform == "linux" and os.geteuid() != 0)
    os.umask(0o077)
    for limit, budget in ((resource.RLIMIT_FSIZE, 4 << 20),
                          (resource.RLIMIT_CPU, 40), (resource.RLIMIT_NOFILE, 128)):
        _, ceiling = resource.getrlimit(limit)
        if ceiling != resource.RLIM_INFINITY:
            budget = min(ceiling, budget)
        resource.setrlimit(limit, (budget, budget))
    # libseccomp sets no_new_privs. Never fall back to an unfiltered run.
    sec = ctypes.CDLL("libseccomp.so.2")
    sec.seccomp_init.argtypes = [ctypes.c_uint32]
    sec.seccomp_init.restype = ctypes.c_void_p
    sec.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    sec.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    sec.seccomp_load.argtypes = [ctypes.c_void_p]
    sec.seccomp_release.argtypes = [ctypes.c_void_p]
    sec.seccomp_release.restype = None
    ctx = sec.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    require(ctx)
    try:
        for call in (b"socket", b"connect", b"io_uring_setup"):
            syscall = sec.seccomp_syscall_resolve_name(call)
            require(syscall >= 0 and sec.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, syscall, 0) == 0)
        require(sec.seccomp_load(ctx) == 0)
    finally:
        sec.seccomp_release(ctx)
    try:
        with socket.socket():
            raise ValueError("unexpected socket permission")
    except PermissionError as exc:
        require(exc.errno == errno.EPERM)
