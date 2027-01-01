#include "../loader_profile.h"

typedef unsigned int u32;
typedef unsigned long long u64;

#define screen_cursor ((u32 (*)(void))SCREEN_CURSOR)
#define screen_printf ((void (*)(u32, u32, u32, u32, const char *, ...))SCREEN_PRINTF)
#define display_update ((void (*)(void))DISPLAY_UPDATE)

/* Stage 1a smoke payload: only proves static-NC execution and the BSS
   callback.  It performs no memory writes, no SMC calls and no block I/O.
   Return nonzero: returning 0 selects the worker's broken completion/error
   branch and causes a reboot on real hardware. */
__attribute__((used, noinline))
u32 start_impl(void *job, void *dest, u64 total, u32 last)
{
    (void)job;
    (void)dest;
    (void)total;
    (void)last;
    u32 line = screen_cursor();
    screen_printf(20, line, 0x40FF40U, 0, "STAGE1A OK");
    display_update();
    return 1;
}
