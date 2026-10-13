# execsnoop

eBPF execve tracer. Logs every process execution pid, uid, comm, filename
to stdout using a ring buffer. Includes a per CPU counter as perCPU map pattern.

## Dependencies

- Linux kernel >= 5.8 (for `BPF_MAP_TYPE_RINGBUF`)
- `clang` >= 11
