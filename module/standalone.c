/* SPDX-License-Identifier: GPL-3.0-or-later
 * Freestanding byte primitives; no libc, VFS or filesystem-specific driver.
 */
#include <stddef.h>
#include <stdint.h>
void *memcpy(void *restrict destination, const void *restrict source, size_t n)
{
    unsigned char *d = destination;
    const unsigned char *s = source;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
    return destination;
}
void *memset(void *destination, int value, size_t n)
{
    unsigned char *d = destination;
    for (size_t i = 0; i < n; ++i)
        d[i] = (unsigned char)value;
    return destination;
}
void *memchr(const void *source, int value, size_t n)
{
    const unsigned char *p = source;
    for (size_t i = 0; i < n; ++i)
        if (p[i] == (unsigned char)value)
            return (void *)(p + i);
    return NULL;
}
int memcmp(const void *left, const void *right, size_t n)
{
    const unsigned char *a = left, *b = right;
    for (size_t i = 0; i < n; ++i)
        if (a[i] != b[i])
            return (int)a[i] - (int)b[i];
    return 0;
}

size_t strlen(const char *text)
{
    const char *end = text;
    while (*end)
        ++end;
    return (size_t)(end - text);
}

void *memmove(void *destination, const void *source, size_t bytes)
{
    unsigned char *out = destination;
    const unsigned char *in = source;
    if ((uintptr_t)out <= (uintptr_t)in) {
        for (size_t i = 0; i < bytes; ++i)
            out[i] = in[i];
    } else {
        while (bytes) {
            --bytes;
            out[bytes] = in[bytes];
        }
    }
    return destination;
}

char *strchr(const char *s, int value)
{
    do {
        if ((unsigned char)*s == (unsigned char)value) return (char *)s;
    } while (*s++);
    return NULL;
}

int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

size_t strnlen(const char *s, size_t max)
{
    size_t n = 0;
    while (n < max && s[n]) ++n;
    return n;
}

int strncmp(const char *a, const char *b, size_t n)
{
    while (n && *a && *a == *b) { ++a; ++b; --n; }
    return n ? (int)(unsigned char)*a - (int)(unsigned char)*b : 0;
}

char *strrchr(const char *s, int value)
{
    const char *last = NULL;
    do {
        if ((unsigned char)*s == (unsigned char)value) last = s;
    } while (*s++);
    return (char *)last;
}

char *strstr(const char *text, const char *part)
{
    if (!*part) return (char *)text;
    size_t n = strlen(part);
    for (; *text; ++text)
        if (*text == *part && !strncmp(text, part, n)) return (char *)text;
    return NULL;
}

/* The operation gate serialises host binding. Each allocation keeps its
 * original owner so that other sessions can be used before it is freed. */
#include <infiltratr/filesystem_module_v2.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef union {
    max_align_t alignment;
    struct {
        const IfsFsHostRuntimeV2 *host;
        size_t length;
    } owner;
} FsAllocation;
static const IfsFsHostRuntimeV2 *active_host;
void fs_bind_allocator(const IfsFsHostRuntimeV2 *host)
{
    active_host = host;
}
void *malloc(size_t count)
{
    if (!active_host || !active_host->allocate || !active_host->release ||
        count > SIZE_MAX - sizeof(FsAllocation))
        return NULL;
    if (!count) count = 1;
    FsAllocation *block = active_host->allocate(active_host->context,
                                                  sizeof(*block) + count);
    if (!block) return NULL;
    block->owner.host = active_host;
    block->owner.length = count;
    return block + 1;
}
void free(void *ptr)
{
    if (!ptr) return;
    FsAllocation *block = (FsAllocation *)ptr - 1;
    const IfsFsHostRuntimeV2 *host = block->owner.host;
    host->release(host->context, block);
}
void *calloc(size_t count, size_t width)
{
    if (width && count > SIZE_MAX / width) return NULL;
    size_t bytes = count * width;
    void *ptr = malloc(bytes);
    if (ptr) memset(ptr, 0, bytes);
    return ptr;
}
void *realloc(void *ptr, size_t count)
{
    if (!ptr) return malloc(count);
    if (!count) { free(ptr); return NULL; }
    FsAllocation *old = (FsAllocation *)ptr - 1;
    const IfsFsHostRuntimeV2 *host = old->owner.host;
    if (count > SIZE_MAX - sizeof(*old)) return NULL;
    FsAllocation *replacement = host->allocate(host->context,
                                                  sizeof(*old) + count);
    if (!replacement) return NULL;
    replacement->owner.host = host;
    replacement->owner.length = count;
    const size_t take = old->owner.length < count ?
                        old->owner.length : count;
    memcpy(replacement + 1, ptr, take);
    host->release(host->context, old);
    return replacement + 1;
}

#include <stdbool.h>
bool infiltratr_u64_add_checked(uint64_t a, uint64_t b, uint64_t *out)
{
    if (!out || b > UINT64_MAX - a) return false;
    *out = a + b;
    return true;
}

static void swap(unsigned char *a,unsigned char *b,size_t n){while(n--){unsigned char t=*a;*a++=*b;*b++=t;}}
static void sift(unsigned char *p,size_t root,size_t n,size_t width,int (*cmp)(const void *,const void *))
{
    while(root<n/2){size_t child=root*2+1;if(child+1<n&&cmp(p+child*width,p+(child+1)*width)<0)++child;
        if(cmp(p+root*width,p+child*width)>=0)return;
        swap(p+root*width,p+child*width,width);root=child;}
}
void qsort(void *base,size_t count,size_t width,int (*cmp)(const void *,const void *))
{
    unsigned char *p=base;if(!width||count<2||count>SIZE_MAX/width)return;
    for(size_t i=count/2;i;)sift(p,--i,count,width,cmp);
    for(size_t i=count;i>1;){--i;swap(p,p+i*width,width);sift(p,0,i,width,cmp);}
}


#include <time.h>
int ifs_ntfs_errno;

struct timespec ifs_ntfs_now(void)
{
    uint64_t ns = active_host && active_host->realtime_ns ?
        active_host->realtime_ns(active_host->context) : 0;
    return (struct timespec){(time_t)(ns / 1000000000u), (long)(ns % 1000000000u)};
}

char *strdup(const char *p)
{
    size_t bytes = strlen(p) + 1;
    char *out = malloc(bytes);
    return out ? memcpy(out, p, bytes) : NULL;
}

char *strcpy(char *dest, const char *source)
{
    return memcpy(dest, source, strlen(source) + 1);
}

char *strncpy(char *dest, const char *source, size_t n)
{
    size_t used = strnlen(source, n);
    memcpy(dest, source, used);
    if (used < n) memset(dest + used, 0, n - used);
    return dest;
}

int ffs(int value)
{
    unsigned bits = (unsigned)value;
    if (!bits) return 0;
    int index = 1;
    while (!(bits & 1u)) { bits >>= 1; ++index; }
    return index;
}
