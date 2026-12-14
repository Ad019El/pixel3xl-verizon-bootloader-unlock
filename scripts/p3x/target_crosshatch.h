#ifndef TARGET_P3X_H
#define TARGET_P3X_H
/* Google Pixel 3 XL (crosshatch) - Verizon, SP1A.210812.016.C1, kernel 4.9.270-g862f51bac900 */
#define OFF_INIT_TASK             0x2ba2180ULL
#define OFF_INIT_CRED             0x2bb0b08ULL
#define OFF_PERF_PARANOID         0x0ULL
#define OFF_SELINUX_STATE         0x302e890ULL
#define OFF_RND_VA_SPACE          0x0ULL
#define OFF_INIT_STACK            0x2b80000ULL
#define OFF_SCHED_SETSCHED        0x13b6480ULL
#define OFF_KALLSYMS_LOOKUP_NAME  0x0ULL
#define OFF_SCHEDULE              0x192e170ULL
#define LEN_SCHEDULE              0xe88ULL
#define LEN_SCHED_SETSCHED        0x200ULL
#define TASK_PRIO        0x0
#define TASK_CRED        0x828
#define TASK_REAL_CRED   0x820
#define TASK_PI_WAITERS  0x908
#define TASK_PI_LOCK     0x8fc
#define TASK_PI_BLOCKED  0x918
#define WAITER_DEPTH 0x2d8
#define STAMP_DEPTH  0x388
#define STAMP_OFF(f) (STAMP_DEPTH - WAITER_DEPTH + (f))
#endif
