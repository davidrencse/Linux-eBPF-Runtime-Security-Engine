#ifndef __EDR_H
#define __EDR_H

#define EDR_COMM_LEN 16
#define EDR_PATH_LEN 256
#define EDR_ARGS_LEN 256

enum edr_event_type {
	EV_EXEC = 1,
	EV_FORK = 2,
	EV_EXIT = 3,
	EV_FILE_OPEN = 4,
	EV_UNLINK = 5,
	EV_RENAME = 6,
	EV_CONNECT = 7,
	EV_MODULE = 8,
	EV_PTRACE = 9,
	EV_PRIV = 10,
	EV_BPF = 11,
	EV_SIGNAL = 12,
};

#define VERDICT_ALLOW 0
#define VERDICT_DENY  1
#define VERDICT_AUDIT 2

#define REASON_NONE           0
#define REASON_RESTRICTED     1
#define REASON_BLOCKED_EXE    2
#define REASON_BLOCKED_DEST   3
#define REASON_UNTRUSTED_EXEC 4
#define REASON_MODULE_LOCK    5
#define REASON_PTRACE_LOCK    6
#define REASON_SELF_PROTECT   7
#define REASON_BPF_LOCK       8

#define RESTRICT_EXEC  (1u << 0)
#define RESTRICT_NET   (1u << 1)
#define RESTRICT_WRITE (1u << 2)

#define POSTURE_DENY_UNTRUSTED_EXEC (1u << 0)
#define POSTURE_DENY_MODULES        (1u << 1)
#define POSTURE_DENY_PTRACE         (1u << 2)
#define POSTURE_DENY_BPF            (1u << 3)

#define EXEC_F_STDIN_SOCK  (1u << 0)
#define EXEC_F_STDOUT_SOCK (1u << 1)
#define EXEC_F_ANON_EXE    (1u << 2)
#define EXEC_F_SETUID      (1u << 3)
#define EXEC_F_UNTRUSTED   (1u << 4)

#define PROTECT_WRITE  (1u << 0)
#define PROTECT_DELETE (1u << 1)

#define WATCH_READ  (1u << 0)
#define WATCH_WRITE (1u << 1)
#define WATCH_DIR   (1u << 2)

struct edr_config {
	__u32 agent_tgid;
	__u32 enforce;
	__u32 posture;
	__u32 self_protect;
};

struct restriction {
	__u32 flags;
	__u32 policy_id;
};

struct inode_key {
	__u64 ino;
	__u32 dev;
	__u32 _pad;
};

struct net_key {
	__u8 addr[16];
	__u16 port;
	__u16 family;
	__u32 _pad;
};

struct event_header {
	__u64 ts_ns;
	__u32 type;
	__u32 pid;
	__u32 tgid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 euid;
	__u8 verdict;
	__u8 reason;
	__u16 _pad0;
	__u64 cgroup_id;
	char comm[EDR_COMM_LEN];
};

struct exec_data {
	__u64 ino;
	__s64 mtime;
	__u32 dev;
	__u32 flags;
	__u32 args_len;
	__u32 _pad;
	char filename[EDR_PATH_LEN];
	char args[EDR_ARGS_LEN];
};

struct fork_data {
	__u32 child_tgid;
	__u32 _pad;
};

struct exit_data {
	__s32 exit_code;
	__u32 _pad;
};

struct file_data {
	__u64 ino;
	__u64 dir_ino;
	__u64 new_dir_ino;
	__u32 dev;
	__u32 flags;
	__u32 fmode;
	__u32 watch;
	char path[EDR_PATH_LEN];
	char aux[EDR_PATH_LEN];
};

struct connect_data {
	__u16 family;
	__u16 dport;
	__u16 sock_type;
	__u16 _pad;
	__u8 daddr[16];
};

struct module_data {
	__u32 source;
	__u32 _pad;
	char name[EDR_PATH_LEN];
};

struct ptrace_data {
	__u32 target_tgid;
	__u32 mode;
	char target_comm[EDR_COMM_LEN];
};

struct priv_data {
	__u32 old_uid;
	__u32 old_euid;
	__u32 new_uid;
	__u32 new_euid;
};

struct bpf_data {
	__u32 cmd;
	__u32 _pad;
};

struct signal_data {
	__u32 target_tgid;
	__s32 sig;
};

struct event {
	struct event_header hdr;
	union {
		struct exec_data exec;
		struct fork_data fork;
		struct exit_data exit;
		struct file_data file;
		struct connect_data connect;
		struct module_data module;
		struct ptrace_data ptrace;
		struct priv_data priv;
		struct bpf_data bpf;
		struct signal_data signal;
	};
};

_Static_assert(sizeof(struct event_header) == 64, "event_header layout");
_Static_assert(sizeof(struct exec_data) == 544, "exec_data layout");
_Static_assert(sizeof(struct file_data) == 552, "file_data layout");
_Static_assert(sizeof(struct event) == 616, "event layout");
_Static_assert(sizeof(struct inode_key) == 16, "inode_key layout");
_Static_assert(sizeof(struct net_key) == 24, "net_key layout");
_Static_assert(sizeof(struct edr_config) == 16, "edr_config layout");

#endif
