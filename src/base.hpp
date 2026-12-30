// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "filesystem_partition_v2.h"
#include <stddef.h>
#include <stdint.h>

// All heap storage belongs to a V2 host. The compiler may emit calls to
// byte primitives even with freestanding aggregate initialisation.
#ifndef SANITISE
extern "C" __attribute__((used,externally_visible)) void *memset(void *dst,int v,size_t n) noexcept {
    auto p=static_cast<unsigned char*>(dst);
    __asm__ volatile("rep stosb" : "+D"(p), "+c"(n) : "a"(static_cast<unsigned char>(v)) : "memory");
    return dst;
}
extern "C" __attribute__((used,externally_visible)) void *memcpy(void *dst,const void *src,size_t n) noexcept {
    auto d=static_cast<unsigned char*>(dst);
    auto s=static_cast<const unsigned char*>(src);
    __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
    return dst;
}
extern "C" __attribute__((used,externally_visible)) void *memmove(void *dst,const void *src,size_t n) noexcept {
    if(uintptr_t(dst)<=uintptr_t(src))return memcpy(dst,src,n);
    auto d=static_cast<unsigned char*>(dst);
    auto s=static_cast<const unsigned char*>(src);
    while(n){--n;d[n]=s[n];}
    return dst;
}
#else
#include <string.h>
#endif
namespace fs {
using u8=uint8_t;using u16=uint16_t;using u32=uint32_t;using u64=uint64_t;
using Host=IfsFsHostRuntimeV2;
using Info=IfsFsVolumeInfoV2;
using Entry=IfsFsEntryV2;
using Meta=IfsFsMetadataV2;
using Profile=IfsFsFormatProfileV2;
using Extent=IfsFsExtentV2;
using Region=IfsFsAllocationRangeV2;
using Group=IfsFsGroupHeaderV2;
constexpr int ok=IFS_FS_OK, end=IFS_FS_END, missing=IFS_FS_NOT_FOUND,
 invalid=IFS_FS_INVALID, io=IFS_FS_IO_ERROR, corrupt=IFS_FS_CORRUPT,
 full=IFS_FS_NO_SPACE, exists=IFS_FS_EXISTS, denied=IFS_FS_ACCESS,
 nomem=IFS_FS_NO_MEMORY, unsupported=IFS_FS_UNSUPPORTED, busy=IFS_FS_BUSY;
constexpr u32 file=IFS_FS_ENTRY_FILE, dir=IFS_FS_ENTRY_DIRECTORY;
constexpr u64 MiB=1048576;
#define TRY(expr) do{const int result_=(expr);if(result_!=0)return result_;}while(false)
constexpr u64 min(u64 a,u64 b){return a<b?a:b;}
constexpr u64 max(u64 a,u64 b){return a>b?a:b;}
constexpr u64 ceildiv(u64 a,u64 n){return a/n+(a%n!=0);}
constexpr u64 align(u64 a,u64 n){return ceildiv(a,n)*n;}
constexpr bool power(u64 a){return a && !(a&(a-1));}
inline u64 get(const u8 *p,unsigned n,bool be=false){
    u64 v=0;
    for(unsigned i=0;i<n;++i)v=(v<<8)|p[be?i:n-i-1];
    return v;
}
inline void put(u8* p,u64 v,unsigned n){
    for(unsigned i=0;i<n;++i){p[i]=u8(v);v>>=8;}
}
// The module ABI targets little-endian amd64. Use explicitly unaligned
// loads so that packed structures never require a misaligned C++ object.
template<class T> inline T load_le(const u8*p){
    T v;__builtin_memcpy(&v,p,sizeof v);return v;
}
inline u16 r16(const u8*p){return load_le<u16>(p);}
inline u32 r32(const u8*p){return load_le<u32>(p);}
inline u64 r64(const u8*p){return load_le<u64>(p);}
inline void w16(u8*p,u64 v){put(p,v,2);}
inline void w32(u8*p,u64 v){put(p,v,4);}
inline void w64(u8*p,u64 v){put(p,v,8);}
inline bool bit(const u8*map,u64 i){return map[i/8]&(1u<<(i%8));}
inline void mark(u8*map,u64 i,bool on){
    const u8 mask=1u<<(i%8);
    if(on)map[i/8]|=mask;else map[i/8]&=u8(~mask);
}
// Count exactly the declared bits, excluding byte padding. SWAR counting
// keeps the portable binary independent of POPCNT and compiler runtimes.
inline u64 set_bits(const u8*map,u64 count){
    u64 sum=0;
    while(count>=64){
        u64 x=r64(map);
        x-=((x>>1)&0x5555555555555555ULL);
        x=(x&0x3333333333333333ULL)+((x>>2)&0x3333333333333333ULL);
        sum+=(((x+(x>>4))&0x0f0f0f0f0f0f0f0fULL)*0x0101010101010101ULL)>>56;
        count-=64;map+=8;
    }
    for(unsigned i=0;i<count;++i)sum+=bit(map,i);
    return sum;
}
inline bool same(const void*a,const void*b,size_t n){
    auto x=(const u8*)a,y=(const u8*)b;
    while(n>=32){
        const u64 mismatch=(r64(x)^r64(y))|(r64(x+8)^r64(y+8))|
            (r64(x+16)^r64(y+16))|(r64(x+24)^r64(y+24));
        if(mismatch)return false;
        n-=32;x+=32;y+=32;
    }
    for(size_t i=0;i<n;++i)if(x[i]!=y[i])return false;
    return true;
}
inline size_t len(const char*s){size_t n=0;while(s[n])++n;return n;}
inline bool equal(const char*a,const char*b){
    while(*a && *a==*b){++a;++b;}
    return *a==*b;
}
inline int text(char*out,u32 cap,u32*written,const char*s){
    if(!written)return invalid;
    *written=0;
    if(!out||!cap)return invalid;
    const u32 n=len(s);
    if(n>=cap)return full;
    memcpy(out,s,n+1);*written=n;
    return ok;
}
inline bool readonly(const Host&h){return h.capabilities&IFS_FS_HOST_READ_ONLY;}
inline bool cancelled(const Host&h){return h.cancelled&&h.cancelled(h.context);}
inline u64 now(const Host&h){return h.realtime_ns?h.realtime_ns(h.context):0;}
struct Buffer {
    const Host *owner=nullptr;
    u8* p=nullptr;
    size_t size=0;
    Buffer()=default;
    Buffer(const Buffer&)=delete;
    Buffer&operator=(const Buffer&)=delete;
    void reset(){if(p)owner->release(owner->context,p);p=nullptr;size=0;}
    ~Buffer(){reset();}
    int alloc(const Host&h,size_t n,bool clear=true){
        if(!n)return invalid;
        if(size!=n){
            reset();owner=&h;p=(u8*)h.allocate(h.context,n);
            if(!p)return nomem;
            size=n;
        }
        if(clear)memset(p,0,n);
        return ok;
    }
};
struct Media {
    Host h{};
    explicit Media(const Host&src){
        memcpy(&h,&src,min(src.structure_bytes,sizeof(h)));
        if(h.structure_bytes<IFS_FS_HOST_V2_ENTROPY_BYTES)h.random_bytes=nullptr;
    }
    int read(u64 at,void*out,u32 size)const{return ifs_fs_host_read_bytes_v2(&h,at,out,size);}
    int write(u64 at,const void*src,u32 size)const{return ifs_fs_host_write_bytes_v2(&h,at,src,size);}
    int flush()const{return readonly(h)?denied:h.flush(h.context)?io:ok;}
    int verify(u64 at,const void*data,u32 n)const{
        Buffer b;TRY(b.alloc(h,n,false));TRY(read(at,b.p,n));
        return same(b.p,data,n)?ok:io;
    }
};
// A path component is length checked before conversion to the native encoding.
inline int component(const char*&path,char*name){
    if(!path||*path!='/')return invalid;
    ++path;
    unsigned n=0;
    while(*path && *path!='/'){
        if(n==765)return invalid;
        name[n++]=*path++;
    }
    name[n]=0;
    return !n||equal(name,".")||equal(name,"..")?invalid:ok;
}
struct Node {
    u64 id=0,size=0;
    u32 type=0,mode=0,uid=0,gid=0,attrs=0;
    char name[768]; // only the NUL-terminated prefix is used
};
enum class Edit { create, write, shrink, unlink, rename, hardlink, reserve, zero };
struct Change {
    Edit op;
    const char*path;
    const char*to=nullptr;
    u64 offset=0;
    const void*data=nullptr;
    u32 count=0;
    u64 until=0;
    u64 end_byte()const{return op==Edit::zero?until:offset+count;}
    u64 new_size(u64 current)const{
        if(op==Edit::reserve)return min(current,offset);
        if(op==Edit::zero)return current;
        return op==Edit::shrink?offset:max(current,offset+count);
    }
    void apply(u8*p,u64 start,u64 end)const{
        const auto lo=max(start,offset),hi=min(end,end_byte());
        if(lo>=hi)return;
        if(op==Edit::zero)memset(p+(lo-start),0,hi-lo);
        else memcpy(p+(lo-start),(const u8*)data+(lo-offset),hi-lo);
    }
};
struct Page {
    u64 skip;
    Extent*out;
    u32 cap,used=0;
    bool more=false;
    // Keep one uncommitted run so pagination can merge adjacent fragments.
    Extent run{};
    void emit(){
        if(!run.length)return;
        if(skip)--skip;
        else if(used<cap)out[used++]=run;
        else more=true;
        run={};
    }
    void add(u64 logical,u64 physical,u64 count,bool hole=false){
        if(run.length && (hole==(run.flags!=0)) && run.logical_offset+run.length==logical &&
           (hole||run.physical_offset+run.length==physical))run.length+=count;
        else {emit();run={logical,physical,count,hole?1u:0u,0};}
    }
};
struct Session : Media {
    // Construct directly in the memory supplied by the host. No global
    // allocator, hosted placement-new header or C++ runtime is needed.
    static void* operator new(size_t,void* storage) noexcept{return storage;}
    using Media::Media;
    Info info{sizeof(Info)};
    char label[768]{};
    bool dirty=false,failed=false,executed=false;
    uintptr_t plan_id=0;
    int available()const{return failed?io:dirty?busy:ok;}
};
}
