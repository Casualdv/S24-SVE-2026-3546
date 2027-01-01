#include "../loader_profile.h"

typedef unsigned int u32;
typedef unsigned long long u64;

/* Minimal static-NC execution proof: no screen calls, no SMC, no flash I/O.
   Return 1 so the worker takes its live completion path instead of the
   x0 == 0 path that resets on hardware. */
static const char smoke_marker[]
    __attribute__((used, section(".text.keep"))) = "STAGE1A OK\0";

__attribute__((used, noinline))
u32 start_impl(void *job, void *dest, u64 total, u32 last)
{
    (void)job;
    (void)dest;
    (void)total;
    (void)last;
    return 1;
}
