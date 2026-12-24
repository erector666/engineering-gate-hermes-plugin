"""Windows Job Object limits for a single untrusted verification command."""
import ctypes
from ctypes import wintypes


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('PerProcessUserTimeLimit', ctypes.c_longlong),
        ('PerJobUserTimeLimit', ctypes.c_longlong),
        ('LimitFlags', wintypes.DWORD),
        ('MinimumWorkingSetSize', ctypes.c_size_t),
        ('MaximumWorkingSetSize', ctypes.c_size_t),
        ('ActiveProcessLimit', wintypes.DWORD),
        ('Affinity', ctypes.c_size_t),
        ('PriorityClass', wintypes.DWORD),
        ('SchedulingClass', wintypes.DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BasicLimitInformation', JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ('IoInfo', ctypes.c_byte * 48),
        ('ProcessMemoryLimit', ctypes.c_size_t),
        ('JobMemoryLimit', ctypes.c_size_t),
        ('PeakProcessMemoryUsed', ctypes.c_size_t),
        ('PeakJobMemoryUsed', ctypes.c_size_t),
    ]


LIMIT_ACTIVE_PROCESS = 0x8
LIMIT_JOB_TIME = 0x4
LIMIT_PROCESS_MEMORY = 0x100
LIMIT_JOB_MEMORY = 0x200
LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JOB_EXTENDED_LIMIT_INFO = 9


def _kernel():
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.CreateJobObjectW.restype = wintypes.HANDLE
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k.SetInformationJobObject.argtypes = [wintypes.HANDLE, wintypes.INT, ctypes.c_void_p, wintypes.DWORD]
    k.SetInformationJobObject.restype = wintypes.BOOL
    k.QueryInformationJobObject.argtypes = [wintypes.HANDLE, wintypes.INT, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
    k.QueryInformationJobObject.restype = wintypes.BOOL
    k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k.AssignProcessToJobObject.restype = wintypes.BOOL
    k.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k.TerminateJobObject.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    return k


def create_job(*, memory_bytes, active_process_limit, cpu_timeout_seconds):
    if type(memory_bytes) is not int or not (16 * 1024 * 1024 <= memory_bytes <= 2 * 1024 * 1024 * 1024):
        raise ValueError('invalid job memory limit')
    if type(active_process_limit) is not int or not (1 <= active_process_limit <= 32):
        raise ValueError('invalid active process limit')
    if type(cpu_timeout_seconds) is not int or not (1 <= cpu_timeout_seconds <= 3600):
        raise ValueError('invalid job CPU timeout')
    k = _kernel()
    job = k.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    lim = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    lim.BasicLimitInformation.LimitFlags = (LIMIT_ACTIVE_PROCESS | LIMIT_JOB_TIME |
                                             LIMIT_PROCESS_MEMORY | LIMIT_JOB_MEMORY |
                                             LIMIT_KILL_ON_JOB_CLOSE)
    lim.BasicLimitInformation.ActiveProcessLimit = active_process_limit
    lim.BasicLimitInformation.PerJobUserTimeLimit = int(cpu_timeout_seconds * 10_000_000)
    lim.ProcessMemoryLimit = memory_bytes
    lim.JobMemoryLimit = memory_bytes
    if not k.SetInformationJobObject(job, JOB_EXTENDED_LIMIT_INFO, ctypes.byref(lim), ctypes.sizeof(lim)):
        err = ctypes.get_last_error(); k.CloseHandle(job)
        raise ctypes.WinError(err)
    return job


def assign(job, process_handle):
    k = _kernel()
    if not k.AssignProcessToJobObject(job, int(process_handle)):
        raise ctypes.WinError(ctypes.get_last_error())


def terminate(job, exit_code=1):
    k = _kernel()
    if not k.TerminateJobObject(job, exit_code):
        raise ctypes.WinError(ctypes.get_last_error())


def close(job):
    _kernel().CloseHandle(job)


def query(job):
    k = _kernel()
    lim = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    if not k.QueryInformationJobObject(job, JOB_EXTENDED_LIMIT_INFO, ctypes.byref(lim), ctypes.sizeof(lim), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return {
        'limit_flags': int(lim.BasicLimitInformation.LimitFlags),
        'active_process_limit': int(lim.BasicLimitInformation.ActiveProcessLimit),
        'per_job_user_time_limit_100ns': int(lim.BasicLimitInformation.PerJobUserTimeLimit),
        'process_memory_limit': int(lim.ProcessMemoryLimit),
        'job_memory_limit': int(lim.JobMemoryLimit),
        'peak_process_memory_used': int(lim.PeakProcessMemoryUsed),
        'peak_job_memory_used': int(lim.PeakJobMemoryUsed),
    }
