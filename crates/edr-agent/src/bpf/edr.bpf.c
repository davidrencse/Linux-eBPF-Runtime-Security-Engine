// SPDX-License-Identifier: GPL-2.0
/*
 * Kernel side of the EDR engine.
 *
 * Sensors:   sched tracepoints (exec/fork/exit) + security hooks.
 * Enforcers: the same security hooks attached as BPF LSM programs. They only
 *            consult maps that user space fills (restricted processes, blocked
 *            executables/destinations, posture flags), so all *decisions* are
 *            made by the agent and the kernel side stays small and verifiable.
 *
 * Every security hook exists twice: `lsm_*` (can block, needs lsm=...,bpf)
 * and `fentry_*` on the matching security_*() function (observe only). The
 * agent autoloads one set depending on whether BPF LSM is active.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "edr.h"

char LICENSE[] SEC("license") = "GPL";

/* Macros that live in kernel headers, not in vmlinux.h. */
#define EDR_EPERM              1
#define EDR_AF_INET            2
#define EDR_AF_INET6           10
#define EDR_FMODE_WRITE        0x2
#define EDR_S_IFMT             00170000
#define EDR_S_IFSOCK           0140000
#define EDR_S_ISUID            04000
#define EDR_PTRACE_MODE_ATTACH 0x02
#define EDR_MAX_DIR_DEPTH      8

/* ------------------------------------------------------------------ maps */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 * 1024 * 1024); /* resized by the agent */
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct edr_config);
} config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32); /* tgid */
	__type(value, struct restriction);
} restricted SEC(".maps");

/* Children inherit policy IDs. Revoking the shared policy invalidates every
 * descendant immediately, including forks racing with user-space cleanup. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32);
	__type(value, __u32); /* current RESTRICT_* flags */
} restriction_policies SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct inode_key);
	__type(value, __u32); /* policy id */
} blocked_exes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct net_key);
	__type(value, __u32); /* policy id */
} blocked_dests SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct inode_key);
	__type(value, __u32); /* WATCH_READ | WATCH_WRITE */
} watched_inodes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct inode_key);
	__type(value, __u32);
} watched_dirs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct inode_key);
	__type(value, __u32);
} untrusted_dirs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct inode_key);
	__type(value, __u32); /* PROTECT_* */
} protected_inodes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

/* --------------------------------------------------------------- helpers */

static __always_inline struct edr_config *get_config(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&config, &zero);
}

static __always_inline __u32 current_tgid(void)
{
	return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline bool is_agent(const struct edr_config *cfg, __u32 tgid)
{
	return cfg->agent_tgid != 0 && cfg->agent_tgid == tgid;
}

static __always_inline __u32 restriction_of(__u32 tgid)
{
	struct restriction *r = bpf_map_lookup_elem(&restricted, &tgid);
	__u32 *flags;
	if (!r)
		return 0;
	flags = bpf_map_lookup_elem(&restriction_policies, &r->policy_id);
	return flags ? *flags : 0;
}

static __always_inline bool protected_for(const struct inode_key *key, __u32 what)
{
	__u32 *flags = bpf_map_lookup_elem(&protected_inodes, key);

	return flags && (*flags & what);
}

static __always_inline void inode_key_of(struct inode *inode, struct inode_key *key)
{
	key->ino = BPF_CORE_READ(inode, i_ino);
	key->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	key->_pad = 0;
}

/* Only programs attached as LSM can actually block. */
static __always_inline __u8 verdict_for(const struct edr_config *cfg, bool lsm, __u8 reason)
{
	if (reason == REASON_NONE)
		return VERDICT_ALLOW;
	return (lsm && cfg->enforce) ? VERDICT_DENY : VERDICT_AUDIT;
}

static __always_inline int ret_for(__u8 verdict)
{
	return verdict == VERDICT_DENY ? -EDR_EPERM : 0;
}

static __always_inline struct event *new_event(__u32 type, __u8 verdict, __u8 reason)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	struct task_struct *task;
	__u64 pid_tgid, uid_gid;

	if (!e) {
		__u32 zero = 0;
		__u64 *cnt = bpf_map_lookup_elem(&dropped, &zero);

		if (cnt)
			*cnt += 1;
		return NULL;
	}

	task = (struct task_struct *)bpf_get_current_task();
	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid = bpf_get_current_uid_gid();

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.type = type;
	e->hdr.pid = (__u32)pid_tgid;
	e->hdr.tgid = pid_tgid >> 32;
	e->hdr.ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->hdr.uid = (__u32)uid_gid;
	e->hdr.gid = uid_gid >> 32;
	e->hdr.euid = BPF_CORE_READ(task, cred, euid.val);
	e->hdr.verdict = verdict;
	e->hdr.reason = reason;
	e->hdr._pad0 = 0;
	e->hdr.cgroup_id = bpf_get_current_cgroup_id();
	bpf_get_current_comm(e->hdr.comm, sizeof(e->hdr.comm));
	return e;
}

/* struct inode timestamps changed layout in 6.7 and 6.11; CO-RE picks one. */
struct inode___v611 {
	time64_t i_mtime_sec;
} __attribute__((preserve_access_index));

struct inode___v67 {
	struct timespec64 __i_mtime;
} __attribute__((preserve_access_index));

struct inode___old {
	struct timespec64 i_mtime;
} __attribute__((preserve_access_index));

static __always_inline __s64 inode_mtime(struct inode *inode)
{
	struct inode___v611 *v611 = (void *)inode;
	struct inode___v67 *v67 = (void *)inode;
	struct inode___old *old = (void *)inode;

	if (bpf_core_field_exists(v611->i_mtime_sec))
		return BPF_CORE_READ(v611, i_mtime_sec);
	if (bpf_core_field_exists(v67->__i_mtime))
		return BPF_CORE_READ(v67, __i_mtime.tv_sec);
	return BPF_CORE_READ(old, i_mtime.tv_sec);
}

/* Is file descriptor `fd` of `task` a socket? Catches shells wired to a
 * network connection (nc -e, socat exec:, python pty reverse shells). */
static __always_inline bool fd_is_socket(struct task_struct *task, unsigned int fd)
{
	struct file **fds = BPF_CORE_READ(task, files, fdt, fd);
	unsigned int max_fds = BPF_CORE_READ(task, files, fdt, max_fds);
	struct file *f = NULL;
	umode_t mode;

	if (!fds || fd >= max_fds)
		return false;
	if (bpf_probe_read_kernel(&f, sizeof(f), &fds[fd]) || !f)
		return false;
	mode = BPF_CORE_READ(f, f_inode, i_mode);
	return (mode & EDR_S_IFMT) == EDR_S_IFSOCK;
}

/* Walk up to EDR_MAX_DIR_DEPTH parents looking for an untrusted directory. */
static __always_inline bool in_untrusted_dir(struct file *file)
{
	struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
	struct inode_key key = {};

#pragma unroll
	for (int i = 0; i < EDR_MAX_DIR_DEPTH; i++) {
		struct dentry *parent = BPF_CORE_READ(d, d_parent);

		if (!parent || parent == d)
			break;
		d = parent;
		inode_key_of(BPF_CORE_READ(d, d_inode), &key);
		if (bpf_map_lookup_elem(&untrusted_dirs, &key))
			return true;
	}
	return false;
}

/* ---------------------------------------------------- process lifecycle */

SEC("tp_btf/sched_process_exec")
int BPF_PROG(edr_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	struct edr_config *cfg = get_config();
	struct event *e;
	struct inode *inode;
	unsigned long start, end, len;
	umode_t mode;
	__u32 flags = 0;

	if (!cfg || is_agent(cfg, current_tgid()))
		return 0;
	e = new_event(EV_EXEC, VERDICT_ALLOW, REASON_NONE);
	if (!e)
		return 0;

	inode = BPF_CORE_READ(bprm, file, f_inode);
	mode = BPF_CORE_READ(inode, i_mode);
	e->exec.ino = BPF_CORE_READ(inode, i_ino);
	e->exec.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	e->exec.mtime = inode_mtime(inode);
	if (BPF_CORE_READ(inode, __i_nlink) == 0)
		flags |= EXEC_F_ANON_EXE;
	if (mode & EDR_S_ISUID)
		flags |= EXEC_F_SETUID;
	if (fd_is_socket(p, 0))
		flags |= EXEC_F_STDIN_SOCK;
	if (fd_is_socket(p, 1))
		flags |= EXEC_F_STDOUT_SOCK;
	if (in_untrusted_dir(BPF_CORE_READ(bprm, file)))
		flags |= EXEC_F_UNTRUSTED;
	e->exec.flags = flags;
	e->exec._pad = 0;
	bpf_probe_read_kernel_str(e->exec.filename, sizeof(e->exec.filename),
				  BPF_CORE_READ(bprm, filename));

	/* argv sits in the fresh mm right after exec; copy it raw. */
	start = BPF_CORE_READ(p, mm, arg_start);
	end = BPF_CORE_READ(p, mm, arg_end);
	len = end > start ? end - start : 0;
	if (len > EDR_ARGS_LEN - 1)
		len = EDR_ARGS_LEN - 1;
	len &= EDR_ARGS_LEN - 1; /* keeps the verifier's bound tight */
	if (bpf_probe_read_user(e->exec.args, len, (void *)start) != 0)
		len = 0;
	e->exec.args_len = len;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(edr_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 child_pid = BPF_CORE_READ(child, pid);
	__u32 child_tgid = BPF_CORE_READ(child, tgid);
	__u32 parent_tgid = BPF_CORE_READ(parent, tgid);
	struct restriction *r;
	struct edr_config *cfg;
	struct event *e;

	if (child_pid != child_tgid)
		return 0; /* a new thread, not a new process */

	/* Quarantine follows the process tree inside the kernel, so a child
	 * forked between detection and user-space reaction cannot escape. */
	r = bpf_map_lookup_elem(&restricted, &parent_tgid);
	if (r && bpf_map_lookup_elem(&restriction_policies, &r->policy_id)) {
		struct restriction inherited = *r;

		bpf_map_update_elem(&restricted, &child_tgid, &inherited, BPF_ANY);
	}

	cfg = get_config();
	if (!cfg || is_agent(cfg, parent_tgid))
		return 0;
	e = new_event(EV_FORK, VERDICT_ALLOW, REASON_NONE);
	if (!e)
		return 0;
	e->fork.child_tgid = child_tgid;
	e->fork._pad = 0;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(edr_exit, struct task_struct *p)
{
	__u32 tgid = BPF_CORE_READ(p, tgid);
	struct edr_config *cfg;
	struct event *e;

	/* Report once, when the last thread of the group is gone. */
	if (BPF_CORE_READ(p, signal, live.counter) != 0)
		return 0;
	bpf_map_delete_elem(&restricted, &tgid);

	cfg = get_config();
	if (!cfg || is_agent(cfg, tgid))
		return 0;
	e = new_event(EV_EXIT, VERDICT_ALLOW, REASON_NONE);
	if (!e)
		return 0;
	e->exit.exit_code = BPF_CORE_READ(p, exit_code);
	e->exit._pad = 0;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ------------------------------------------------- shared hook bodies */

static __always_inline int do_bprm_check(struct linux_binprm *bprm, bool lsm)
{
	struct edr_config *cfg = get_config();
	__u32 tgid = current_tgid();
	struct inode_key key = {};
	__u8 reason = REASON_NONE, verdict;
	struct file *file;
	struct event *e;

	if (!cfg || is_agent(cfg, tgid))
		return 0;

	file = BPF_CORE_READ(bprm, file);
	inode_key_of(BPF_CORE_READ(file, f_inode), &key);
	if (restriction_of(tgid) & RESTRICT_EXEC)
		reason = REASON_RESTRICTED;
	else if (bpf_map_lookup_elem(&blocked_exes, &key))
		reason = REASON_BLOCKED_EXE;
	else if ((cfg->posture & POSTURE_DENY_UNTRUSTED_EXEC) && in_untrusted_dir(file))
		reason = REASON_UNTRUSTED_EXEC;
	if (reason == REASON_NONE)
		return 0;

	/* A blocked exec never reaches sched_process_exec, so report it here. */
	verdict = verdict_for(cfg, lsm, reason);
	e = new_event(EV_EXEC, verdict, reason);
	if (e) {
		e->exec.ino = key.ino;
		e->exec.dev = key.dev;
		e->exec.mtime = 0;
		e->exec.flags = 0;
		e->exec.args_len = 0;
		e->exec._pad = 0;
		bpf_probe_read_kernel_str(e->exec.filename, sizeof(e->exec.filename),
					  BPF_CORE_READ(bprm, filename));
		bpf_ringbuf_submit(e, 0);
	}
	return ret_for(verdict);
}

static __always_inline int do_file_open(struct file *file, bool lsm)
{
	struct edr_config *cfg = get_config();
	__u32 tgid = current_tgid();
	struct inode_key key = {}, dir_key = {};
	__u8 reason = REASON_NONE, verdict;
	__u32 fmode, watch = 0, want, *w;
	struct event *e;
	bool write;

	if (!cfg || is_agent(cfg, tgid))
		return 0;

	fmode = BPF_CORE_READ(file, f_mode);
	write = fmode & EDR_FMODE_WRITE;
	inode_key_of(BPF_CORE_READ(file, f_inode), &key);

	if (write) {
		if (cfg->self_protect && protected_for(&key, PROTECT_WRITE))
			reason = REASON_SELF_PROTECT;
		else if (restriction_of(tgid) & RESTRICT_WRITE)
			reason = REASON_RESTRICTED;
	}

	want = write ? WATCH_WRITE : WATCH_READ;
	w = bpf_map_lookup_elem(&watched_inodes, &key);
	if (w && (*w & want))
		watch |= want;
	if (write) {
		inode_key_of(BPF_CORE_READ(file, f_path.dentry, d_parent, d_inode), &dir_key);
		if (bpf_map_lookup_elem(&watched_dirs, &dir_key))
			watch |= WATCH_DIR | WATCH_WRITE;
	}
	if (!watch && reason == REASON_NONE)
		return 0;

	verdict = verdict_for(cfg, lsm, reason);
	e = new_event(EV_FILE_OPEN, verdict, reason);
	if (e) {
		e->file.ino = key.ino;
		e->file.dev = key.dev;
		e->file.dir_ino = dir_key.ino;
		e->file.new_dir_ino = 0;
		e->file.flags = BPF_CORE_READ(file, f_flags);
		e->file.fmode = fmode;
		e->file.watch = watch;
		if (bpf_d_path(&file->f_path, e->file.path, sizeof(e->file.path)) < 0)
			e->file.path[0] = 0;
		e->file.aux[0] = 0;
		bpf_ringbuf_submit(e, 0);
	}
	return ret_for(verdict);
}

static __always_inline int do_inode_unlink(struct inode *dir, struct dentry *dentry, bool lsm)
{
	struct edr_config *cfg = get_config();
	__u32 tgid = current_tgid();
	struct inode_key key = {}, dir_key = {};
	__u8 reason = REASON_NONE, verdict;
	__u32 watch = 0, *w;
	struct event *e;

	if (!cfg || is_agent(cfg, tgid))
		return 0;

	inode_key_of(BPF_CORE_READ(dentry, d_inode), &key);
	inode_key_of(dir, &dir_key);
	if (cfg->self_protect && protected_for(&key, PROTECT_DELETE))
		reason = REASON_SELF_PROTECT;
	else if (restriction_of(tgid) & RESTRICT_WRITE)
		reason = REASON_RESTRICTED;

	if (bpf_map_lookup_elem(&watched_dirs, &dir_key))
		watch |= WATCH_DIR;
	w = bpf_map_lookup_elem(&watched_inodes, &key);
	if (w && (*w & WATCH_WRITE))
		watch |= WATCH_WRITE;
	if (!watch && reason == REASON_NONE)
		return 0;

	verdict = verdict_for(cfg, lsm, reason);
	e = new_event(EV_UNLINK, verdict, reason);
	if (e) {
		e->file.ino = key.ino;
		e->file.dev = key.dev;
		e->file.dir_ino = dir_key.ino;
		e->file.new_dir_ino = 0;
		e->file.flags = 0;
		e->file.fmode = 0;
		e->file.watch = watch;
		bpf_probe_read_kernel_str(e->file.path, sizeof(e->file.path),
					  BPF_CORE_READ(dentry, d_name.name));
		bpf_probe_read_kernel_str(e->file.aux, sizeof(e->file.aux),
					  BPF_CORE_READ(dentry, d_parent, d_name.name));
		bpf_ringbuf_submit(e, 0);
	}
	return ret_for(verdict);
}

/* Renames are always reported: bursts of them are the clearest
 * user-space-visible signature of ransomware encrypting a tree. */
static __always_inline int do_inode_rename(struct inode *old_dir, struct dentry *old_dentry,
					   struct inode *new_dir, struct dentry *new_dentry,
					   bool lsm)
{
	struct edr_config *cfg = get_config();
	__u32 tgid = current_tgid();
	struct inode_key key = {}, dir_key = {}, new_dir_key = {}, target_key = {};
	__u8 reason = REASON_NONE, verdict;
	__u32 watch = 0;
	struct event *e;

	if (!cfg || is_agent(cfg, tgid))
		return 0;

	inode_key_of(BPF_CORE_READ(old_dentry, d_inode), &key);
	inode_key_of(BPF_CORE_READ(new_dentry, d_inode), &target_key);
	inode_key_of(old_dir, &dir_key);
	inode_key_of(new_dir, &new_dir_key);

	if (cfg->self_protect && (protected_for(&key, PROTECT_DELETE) ||
				  protected_for(&target_key, PROTECT_DELETE)))
		reason = REASON_SELF_PROTECT;
	else if (restriction_of(tgid) & RESTRICT_WRITE)
		reason = REASON_RESTRICTED;
	if (bpf_map_lookup_elem(&watched_dirs, &dir_key) ||
	    bpf_map_lookup_elem(&watched_dirs, &new_dir_key))
		watch |= WATCH_DIR;

	verdict = verdict_for(cfg, lsm, reason);
	e = new_event(EV_RENAME, verdict, reason);
	if (e) {
		e->file.ino = key.ino;
		e->file.dev = key.dev;
		e->file.dir_ino = dir_key.ino;
		e->file.new_dir_ino = new_dir_key.ino;
		e->file.flags = 0;
		e->file.fmode = 0;
		e->file.watch = watch;
		bpf_probe_read_kernel_str(e->file.path, sizeof(e->file.path),
					  BPF_CORE_READ(old_dentry, d_name.name));
		bpf_probe_read_kernel_str(e->file.aux, sizeof(e->file.aux),
					  BPF_CORE_READ(new_dentry, d_name.name));
		bpf_ringbuf_submit(e, 0);
	}
	return ret_for(verdict);
}

static __always_inline int do_socket_connect(struct socket *sock, struct sockaddr *address, bool lsm)
{
	struct edr_config *cfg = get_config();
	__u32 tgid = current_tgid();
	struct net_key key = {};
	__u8 reason = REASON_NONE, verdict;
	__u16 family, port;
	struct event *e;

	if (!cfg || is_agent(cfg, tgid))
		return 0;

	family = BPF_CORE_READ(address, sa_family);
	if (family == EDR_AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)address;

		bpf_probe_read_kernel(key.addr, 4, &sin->sin_addr.s_addr);
		port = bpf_ntohs(BPF_CORE_READ(sin, sin_port));
	} else if (family == EDR_AF_INET6) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;

		bpf_probe_read_kernel(key.addr, 16, &sin6->sin6_addr);
		port = bpf_ntohs(BPF_CORE_READ(sin6, sin6_port));
	} else {
		return 0;
	}
	key.family = family;

	if (restriction_of(tgid) & RESTRICT_NET) {
		reason = REASON_RESTRICTED;
	} else {
		key.port = port;
		if (bpf_map_lookup_elem(&blocked_dests, &key)) {
			reason = REASON_BLOCKED_DEST;
		} else {
			key.port = 0; /* "any port" entry */
			if (bpf_map_lookup_elem(&blocked_dests, &key))
				reason = REASON_BLOCKED_DEST;
		}
	}

	verdict = verdict_for(cfg, lsm, reason);
	e = new_event(EV_CONNECT, verdict, reason);
	if (e) {
		e->connect.family = family;
		e->connect.dport = port;
		e->connect.sock_type = BPF_CORE_READ(sock, type);
		e->connect._pad = 0;
		__builtin_memcpy(e->connect.daddr, key.addr, sizeof(key.addr));
		bpf_ringbuf_submit(e, 0);
	}
	return ret_for(verdict);
}

static __always_inline __u8 lockdown_reason(const struct edr_config *cfg, __u32 tgid,
					    __u32 posture_flag, __u8 posture_reason)
{
	if (restriction_of(tgid))
		return REASON_RESTRICTED;
	if (cfg->posture & posture_flag)
		return posture_reason;
	return REASON_NONE;
}

static __always_inline int do_module_load(struct file *file, __u32 source, bool lsm)
{
	struct edr_config *cfg = get_config();
	__u32 tgid = current_tgid();
	__u8 reason, verdict;
	struct event *e;

	if (!cfg || is_agent(cfg, tgid))
		return 0;

	reason = lockdown_reason(cfg, tgid, POSTURE_DENY_MODULES, REASON_MODULE_LOCK);
	verdict = verdict_for(cfg, lsm, reason);
	e = new_event(EV_MODULE, verdict, reason);
	if (e) {
		e->module.source = source;
		e->module._pad = 0;
		if (file)
			bpf_probe_read_kernel_str(e->module.name, sizeof(e->module.name),
						  BPF_CORE_READ(file, f_path.dentry, d_name.name));
		else
			e->module.name[0] = 0;
		bpf_ringbuf_submit(e, 0);
	}
	return ret_for(verdict);
}

static __always_inline int do_ptrace_check(struct task_struct *child, unsigned int mode, bool lsm)
{
	struct edr_config *cfg = get_config();
	__u32 tgid = current_tgid();
	__u32 target;
	__u8 reason, verdict;
	struct event *e;

	/* READ-mode checks fire for every /proc read; only attach matters. */
	if (!(mode & EDR_PTRACE_MODE_ATTACH))
		return 0;
	if (!cfg || is_agent(cfg, tgid))
		return 0;

	target = BPF_CORE_READ(child, tgid);
	if (cfg->self_protect && is_agent(cfg, target))
		reason = REASON_SELF_PROTECT;
	else
		reason = lockdown_reason(cfg, tgid, POSTURE_DENY_PTRACE, REASON_PTRACE_LOCK);

	verdict = verdict_for(cfg, lsm, reason);
	e = new_event(EV_PTRACE, verdict, reason);
	if (e) {
		e->ptrace.target_tgid = target;
		e->ptrace.mode = mode;
		BPF_CORE_READ_STR_INTO(&e->ptrace.target_comm, child, comm);
		bpf_ringbuf_submit(e, 0);
	}
	return ret_for(verdict);
}

static __always_inline int do_task_fix_setuid(struct cred *new, const struct cred *old)
{
	struct edr_config *cfg = get_config();
	__u32 old_uid, old_euid, new_uid, new_euid;
	struct event *e;

	if (!cfg || is_agent(cfg, current_tgid()))
		return 0;

	old_uid = BPF_CORE_READ(old, uid.val);
	old_euid = BPF_CORE_READ(old, euid.val);
	new_uid = BPF_CORE_READ(new, uid.val);
	new_euid = BPF_CORE_READ(new, euid.val);
	if (old_uid == 0 || (new_uid != 0 && new_euid != 0))
		return 0; /* only report transitions *into* root */

	e = new_event(EV_PRIV, VERDICT_ALLOW, REASON_NONE);
	if (e) {
		e->priv.old_uid = old_uid;
		e->priv.old_euid = old_euid;
		e->priv.new_uid = new_uid;
		e->priv.new_euid = new_euid;
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}

static __always_inline int do_bpf(int cmd, bool lsm)
{
	struct edr_config *cfg;
	__u32 tgid;
	__u8 reason, verdict;
	struct event *e;

	if (cmd != BPF_PROG_LOAD)
		return 0;
	cfg = get_config();
	tgid = current_tgid();
	if (!cfg || is_agent(cfg, tgid))
		return 0;

	reason = lockdown_reason(cfg, tgid, POSTURE_DENY_BPF, REASON_BPF_LOCK);
	verdict = verdict_for(cfg, lsm, reason);
	e = new_event(EV_BPF, verdict, reason);
	if (e) {
		e->bpf.cmd = cmd;
		e->bpf._pad = 0;
		bpf_ringbuf_submit(e, 0);
	}
	return ret_for(verdict);
}

static __always_inline bool harmless_signal(int sig)
{
	/* SIGCHLD, SIGCONT, SIGURG, SIGWINCH and the existence probe (0). */
	return sig == 0 || sig == 17 || sig == 18 || sig == 23 || sig == 28;
}

static __always_inline int do_task_kill(struct task_struct *p, int sig, bool lsm)
{
	struct edr_config *cfg = get_config();
	__u32 tgid = current_tgid();
	__u8 verdict;
	struct event *e;

	if (!cfg || !cfg->self_protect || cfg->agent_tgid == 0)
		return 0;
	if (is_agent(cfg, tgid) || harmless_signal(sig))
		return 0;
	if (BPF_CORE_READ(p, tgid) != cfg->agent_tgid)
		return 0;

	verdict = verdict_for(cfg, lsm, REASON_SELF_PROTECT);
	e = new_event(EV_SIGNAL, verdict, REASON_SELF_PROTECT);
	if (e) {
		e->signal.target_tgid = cfg->agent_tgid;
		e->signal.sig = sig;
		bpf_ringbuf_submit(e, 0);
	}
	return ret_for(verdict);
}

/* ------------------------------------------- BPF LSM (enforcing) hooks */
/* The trailing `int ret` LSM argument is deliberately not read: its index
 * differs across kernels for hooks that gained parameters. */

SEC("lsm/bprm_check_security")
int BPF_PROG(lsm_bprm_check, struct linux_binprm *bprm)
{
	return do_bprm_check(bprm, true);
}

SEC("lsm/file_open")
int BPF_PROG(lsm_file_open, struct file *file)
{
	return do_file_open(file, true);
}

SEC("lsm/inode_unlink")
int BPF_PROG(lsm_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	return do_inode_unlink(dir, dentry, true);
}

SEC("lsm/inode_rename")
int BPF_PROG(lsm_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	return do_inode_rename(old_dir, old_dentry, new_dir, new_dentry, true);
}

SEC("lsm/socket_connect")
int BPF_PROG(lsm_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	return do_socket_connect(sock, address, true);
}

SEC("lsm/kernel_read_file")
int BPF_PROG(lsm_kread_file, struct file *file, enum kernel_read_file_id id, bool contents)
{
	if (id != bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE))
		return 0;
	return do_module_load(file, 1, true);
}

SEC("lsm/kernel_load_data")
int BPF_PROG(lsm_kload_data, enum kernel_load_data_id id, bool contents)
{
	if (id != bpf_core_enum_value(enum kernel_load_data_id, LOADING_MODULE))
		return 0;
	return do_module_load(NULL, 2, true);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(lsm_ptrace_check, struct task_struct *child, unsigned int mode)
{
	return do_ptrace_check(child, mode, true);
}

SEC("lsm/task_fix_setuid")
int BPF_PROG(lsm_fix_setuid, struct cred *new, const struct cred *old, int flags)
{
	return do_task_fix_setuid(new, old);
}

SEC("lsm/bpf")
int BPF_PROG(lsm_bpf, int cmd, union bpf_attr *attr, unsigned int size)
{
	return do_bpf(cmd, true);
}

SEC("lsm/task_kill")
int BPF_PROG(lsm_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig)
{
	return do_task_kill(p, sig, true);
}

/* ---------------------------- fentry (observe-only fallback) twins */

SEC("fentry/security_bprm_check")
int BPF_PROG(fentry_bprm_check, struct linux_binprm *bprm)
{
	do_bprm_check(bprm, false);
	return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(fentry_file_open, struct file *file)
{
	do_file_open(file, false);
	return 0;
}

SEC("fentry/security_inode_unlink")
int BPF_PROG(fentry_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	do_inode_unlink(dir, dentry, false);
	return 0;
}

SEC("fentry/security_inode_rename")
int BPF_PROG(fentry_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	do_inode_rename(old_dir, old_dentry, new_dir, new_dentry, false);
	return 0;
}

SEC("fentry/security_socket_connect")
int BPF_PROG(fentry_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	do_socket_connect(sock, address, false);
	return 0;
}

SEC("fentry/security_kernel_read_file")
int BPF_PROG(fentry_kread_file, struct file *file, enum kernel_read_file_id id, bool contents)
{
	if (id == bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE))
		do_module_load(file, 1, false);
	return 0;
}

SEC("fentry/security_kernel_load_data")
int BPF_PROG(fentry_kload_data, enum kernel_load_data_id id, bool contents)
{
	if (id == bpf_core_enum_value(enum kernel_load_data_id, LOADING_MODULE))
		do_module_load(NULL, 2, false);
	return 0;
}

SEC("fentry/security_ptrace_access_check")
int BPF_PROG(fentry_ptrace_check, struct task_struct *child, unsigned int mode)
{
	do_ptrace_check(child, mode, false);
	return 0;
}

SEC("fentry/security_task_fix_setuid")
int BPF_PROG(fentry_fix_setuid, struct cred *new, const struct cred *old, int flags)
{
	do_task_fix_setuid(new, old);
	return 0;
}

SEC("fentry/security_bpf")
int BPF_PROG(fentry_bpf, int cmd, union bpf_attr *attr, unsigned int size)
{
	do_bpf(cmd, false);
	return 0;
}

SEC("fentry/security_task_kill")
int BPF_PROG(fentry_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig)
{
	do_task_kill(p, sig, false);
	return 0;
}
