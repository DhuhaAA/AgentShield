"""Linux worker-only syscall restriction, installed after trusted imports.

No namespace, mount, capability or privileged-container assumptions. Unsupported
architectures/kernels fail closed. This is one layer, not a security certification.
"""
import ctypes,errno,platform,sys


class Filter(ctypes.Structure):
    _fields_=[('code',ctypes.c_ushort),('jt',ctypes.c_ubyte),('jf',ctypes.c_ubyte),('k',ctypes.c_uint)]


class Program(ctypes.Structure):
    _fields_=[('length',ctypes.c_ushort),('filters',ctypes.POINTER(Filter))]


def restrict_linux():
    if sys.platform!='linux':raise RuntimeError('Linux restriction requested on another OS')
    machine=platform.machine().lower()
    if machine in ('aarch64','arm64'):
        arch=0xc00000b7;read=63;write=64
        allowed=(57,80,62,222,226,215,214,134,135,139,98,113,169,172,178,124,93,94,233,216,278,132,128,25)
    elif machine in ('x86_64','amd64'):
        arch=0xc000003e;read=0;write=1
        allowed=(3,5,8,9,10,11,12,13,14,15,202,228,96,39,186,24,60,231,28,25,318,131,219,72)
    else:raise RuntimeError('Unsupported Linux architecture')
    if sys.byteorder!='little':raise RuntimeError('Unsupported byte order')
    libc=ctypes.CDLL(None,use_errno=True)
    libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_void_p,ctypes.c_ulong,ctypes.c_ulong]
    libc.prctl.restype=ctypes.c_int
    def prctl(option,value=0,pointer=None):
        if libc.prctl(option,value,pointer,0,0)!=0:raise OSError(ctypes.get_errno(),'Worker restriction unavailable')
    prctl(4,0)  # PR_SET_DUMPABLE: do not expose worker memory via same-UID tracing.
    prctl(38,1)  # PR_SET_NO_NEW_PRIVS: irreversible, no privilege acquisition by exec.
    if libc.prctl(3,0,None,0,0)!=0 or libc.prctl(39,0,None,0,0)!=1:
        raise RuntimeError('Worker privilege restriction did not take effect')
    allow=0x7fff0000;deny=0x00050000|errno.EPERM
    # Check the syscall architecture before numbers (including x32 rejection by
    # default). Read only stdin; write only stdout/stderr; no new file/socket FD.
    instructions=[(0x20,0,0,4),(0x15,1,0,arch),(0x06,0,0,0x80000000),(0x20,0,0,0),
                  (0x15,0,4,read),(0x20,0,0,16),(0x15,0,1,0),(0x06,0,0,allow),(0x06,0,0,deny),(0x20,0,0,0),
                  (0x15,0,5,write),(0x20,0,0,16),(0x15,1,0,1),(0x15,0,1,2),(0x06,0,0,allow),(0x06,0,0,deny),(0x20,0,0,0)]
    for number in allowed:instructions.extend(((0x15,0,1,number),(0x06,0,0,allow)))
    instructions.append((0x06,0,0,deny))
    filters=(Filter*len(instructions))(*(Filter(*x) for x in instructions))
    program=Program(len(filters),filters)
    prctl(22,2,ctypes.byref(program))  # PR_SET_SECCOMP / SECCOMP_MODE_FILTER.
    return {'mechanism':'seccomp-BPF default EPERM syscall allowlist','architecture':machine,'no_new_privs':True,'dumpable':False}

