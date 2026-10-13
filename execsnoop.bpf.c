#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct event {
    __u32 pid;
    __u32 uid;
    char comm[16];
    char filename[128];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u64));
    __uint(max_entries, 1);
} counts SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(void *ctx)
{
    struct event *e;
    __u32 zero = 0;
    __u64 *cnt;
    unsigned long filename_ptr;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;

    __u64 id = bpf_get_current_pid_tgid();
    e->pid = id >> 32;
    e->uid = bpf_get_current_uid_gid() >> 32;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_probe_read_kernel(&filename_ptr, sizeof(filename_ptr),
                          (void *)ctx + 16);
    bpf_probe_read_user_str(e->filename, sizeof(e->filename),
                            (const char *)filename_ptr);

    bpf_ringbuf_submit(e, 0);

    cnt = bpf_map_lookup_elem(&counts, &zero);
    if (cnt)
        *cnt += 1;

    return 0;
}

char LICENSE[] SEC("license") = "GPL";   
