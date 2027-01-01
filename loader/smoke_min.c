#include "../loader_profile.h"

typedef unsigned int u32;
typedef unsigned long long u64;

/* Keep the transport's mode-4 marker while the payload itself does only a
   return.  No screen calls, no SMC, no memory writes, no block I/O. */
static const char smoke_marker[]
    __attribute__((used, section(".text.keep"))) = "STAGE1A OK\0";

__attribute__((used, noinline))
u32 start_impl(void *job, void *dest, u64 total, u32 last)
{
    (void)job;
    (void)dest;
    (void)total;
    (void)last;
    return 0;
}
