#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
#include <bpf/libbpf.h>

static volatile sig_atomic_t done;
static void on_sigint(int sig) { (void)sig; done = 1; }

struct event {
    __u32 pid;
    __u32 uid;
    char comm[16];
    char filename[128];
};

static int handle_event(void *ctx, void *data, size_t size)
{
    (void)ctx; (void)size;
    struct event *e = data;
    printf("pid=%-6u uid=%-5u %-15s %s\n",
           e->pid, e->uid, e->comm, e->filename);
    return 0;
}

int main(void)
{
    signal(SIGINT, on_sigint);

    struct bpf_object *obj = bpf_object__open_file("execsnoop.bpf.o", NULL);
    if (libbpf_get_error(obj)) {
        fprintf(stderr, "ERROR: can't open execsnoop.bpf.o\n");
        return 1;
    }
    if (bpf_object__load(obj)) {
        fprintf(stderr, "ERROR: can't load BPF object\n");
        return 1;
    }

    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "handle_execve");
    if (!prog || libbpf_get_error(prog)) {
        fprintf(stderr, "ERROR: can't find program\n");
        return 1;
    }
    struct bpf_link *link = bpf_program__attach(prog);
    if (libbpf_get_error(link)) {
        fprintf(stderr, "ERROR: can't attach\n");
        return 1;
    }

    struct bpf_map *rb = bpf_object__find_map_by_name(obj, "rb");
    struct ring_buffer *ring;
    ring = ring_buffer__new(bpf_map__fd(rb), handle_event, NULL, NULL);
    if (!ring || libbpf_get_error(ring)) {
        fprintf(stderr, "ERROR: can't create ring buffer\n");
        return 1;
    }

    printf("Tracing execve... Ctrl+C to stop.\n");
    while (!done)
        ring_buffer__poll(ring, 100);

    struct bpf_map *counts = bpf_object__find_map_by_name(obj, "counts");
    __u32 key = 0;
    __u64 percpu[64] = {0};
    int ncpu = sysconf(_SC_NPROCESSORS_ONLN);

    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = bpf_map__fd(counts);
    attr.key    = (unsigned long)&key;
    attr.value  = (unsigned long)percpu;
    syscall(__NR_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));

    __u64 total = 0;
    for (int i = 0; i < ncpu; i++)
        total += percpu[i];
    printf("\nTotal execve events: %llu\n", total);

    bpf_link__destroy(link);
    bpf_object__close(obj);
    return 0;
}   
