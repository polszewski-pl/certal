"""Windows Job Object owner. Only run with a verified, isolated CPython."""
import base64
import ctypes as c
from ctypes import wintypes as w
import json
import os
import subprocess
import sys
import time


class BasicLimits(c.Structure):
    _fields_ = [
        ("process_time", c.c_int64), ("job_time", c.c_int64), ("flags", w.DWORD),
        ("minimum", c.c_size_t), ("maximum", c.c_size_t), ("processes", w.DWORD),
        ("affinity", c.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD),
    ]


class ExtendedLimits(c.Structure):
    _fields_ = [("limits", BasicLimits), ("io", c.c_uint64 * 6), ("memory", c.c_size_t * 4)]


class Accounting(c.Structure):
    _fields_ = [
        ("times", c.c_int64 * 4), ("faults", w.DWORD), ("total", w.DWORD),
        ("active", w.DWORD), ("terminated", w.DWORD),
    ]


kernel = c.WinDLL("kernel32", use_last_error=True)


def api(name, result, *args):
    fn = getattr(kernel, name)
    fn.restype = result
    fn.argtypes = args
    return fn


create = api("CreateJobObjectW", w.HANDLE, w.LPVOID, w.LPCWSTR)
current = api("GetCurrentProcess", w.HANDLE)
assign = api("AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)
configure = api("SetInformationJobObject", w.BOOL, w.HANDLE, c.c_int, w.LPVOID, w.DWORD)
query = api("QueryInformationJobObject", w.BOOL, w.HANDLE, c.c_int, w.LPVOID, w.DWORD, w.LPVOID)


def join_job():
    # Keep the sole, non-inheritable handle open until process termination.
    job = create(None, None)
    settings = ExtendedLimits()
    settings.limits.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not job or not configure(job, 9, c.byref(settings), c.sizeof(settings)) or not assign(job, current()):
        raise c.WinError(c.get_last_error())
    return job


def field():
    line = sys.stdin.buffer.readline()
    if not line.endswith(b"\n"):
        raise EOFError
    return base64.b64decode(line[:-1], validate=True)


def write(stream, value):
    stream.buffer.write(value)
    stream.buffer.flush()


def main():
    if sys.version_info[:2] != (3, 14) or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        raise RuntimeError("Unsupported interpreter configuration")
    job = join_job()
    home = os.getcwd()
    for line in sys.stdin.buffer:
        marker = line.rstrip(b"\n")
        started = time.monotonic_ns()

        def trace(stage):
            if marker.startswith(b"T"):
                write(sys.stderr, marker + b":" + stage + b";")

        def elapsed():
            return str((time.monotonic_ns() - started) // 1_000_000).encode()

        trace(b"ready")
        cwd = field().decode()
        program = field().decode()
        if program.rstrip(" .").lower().endswith((".cmd", ".bat")) or '"' in program:
            raise ValueError("Batch programs are unsupported")
        args = json.loads(field().decode())
        data = field()
        # Absolute commands need no change to the worker's own directory.
        # For relative names Windows searches from the parent's current directory.
        relative = not os.path.isabs(program)
        if relative:
            os.chdir(cwd)
        try:
            with subprocess.Popen([program, *args], stdin=subprocess.PIPE, stdout=sys.stdout,
                                  stderr=sys.stderr, cwd=cwd, shell=False, close_fds=True,
                                  creationflags=subprocess.CREATE_NO_WINDOW) as child:
                trace(b"launched:" + elapsed())
                child.communicate(data)
                trace(b"exited:" + elapsed())
                code = str(c.c_int32(child.returncode).value).encode()
        finally:
            if relative:
                os.chdir(home)

        # Only an empty worker may be reused. Let Windows finish accounting
        # for the child, then retire the whole job if descendants remain.
        deadline = time.monotonic_ns() + 25_000_000
        stats = Accounting()
        rechecks = 0
        while True:
            if not query(job, 1, c.byref(stats), c.sizeof(stats), None):
                raise c.WinError(c.get_last_error())
            if stats.active == 1:
                break
            if time.monotonic_ns() >= deadline:
                write(sys.stderr, marker + b":retire:" + code + b";")
                return
            time.sleep(0.001)
            rechecks += 1
        trace(b"rechecks:" + str(rechecks).encode())
        write(sys.stdout, marker + b":end;")
        write(sys.stderr, marker + b":exit:" + code + b";")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never retry uncontained or print command arguments / input.
        sys.exit(250)
