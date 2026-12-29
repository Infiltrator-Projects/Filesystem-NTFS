// SPDX-License-Identifier: GPL-3.0-or-later
#include "volume.hpp"
#include "gpt.hpp"
namespace fs {
// Non-blocking gate prevents a recursive host callback from invalidating
// an active lease. Never interpret a caller's opaque token as a pointer.
struct Gate {
    static inline bool held=false;
    bool entered=!__atomic_test_and_set(&held,__ATOMIC_ACQUIRE);
    ~Gate(){if(entered)__atomic_clear(&held,__ATOMIC_RELEASE);}
};
struct Slot {uintptr_t id;Volume*v;};
static Slot slots[32];
static uintptr_t next_id;
static Slot*find(void*handle){
    for(auto&s:slots)if(s.v&&s.id==uintptr_t(handle))return &s;
    return nullptr;
}
#define LOCK Gate gate; if(!gate.entered)return busy
#define LEASE LOCK;Slot*slot=find(handle);if(!slot)return invalid;Volume&v=*slot->v
#define ACTIVE LEASE;TRY(v.available())
static bool unsupported_target(const Host&h){
    // Neither provider accepts a legacy code page, alternate layout options
    // or a multi-device target. Short ABI prefixes have no such suffixes.
    return ifs_fs_host_legacy_codepage_v2(&h) || (h.capabilities&IFS_FS_HOST_MEMBERS) ||
        (h.structure_bytes>=IFS_FS_HOST_V2_OPTIONS_BYTES && h.options_bytes);
}
static int probe(const Host*h,u32*variant){
    if(!variant)return invalid;
    *variant=0;
    LOCK;
    if(!ifs_fs_host_v2_valid(h))return invalid;
    if(unsupported_target(*h))return unsupported;
    return Volume::probe(*h,*variant);
}
static int mount(const Host*h,void**out,Info*info){
    if(!out)return invalid;
    *out=nullptr;
    if(!info||info->structure_bytes<sizeof(Info)||!ifs_fs_host_v2_valid(h))return invalid;
    LOCK;
    if(unsupported_target(*h))return unsupported;
    Slot*empty=nullptr;
    for(auto&s:slots){
        if(!s.v){if(!empty)empty=&s;continue;}
        if(!readonly(*h)||!readonly(s.v->h))return busy;
    }
    if(!empty||next_id==UINTPTR_MAX)return busy;
    void*p=h->allocate(h->context,sizeof(Volume));if(!p)return nomem;
    auto*v=new(p)Volume(*h);
    int rc=v->open();
    if(rc){v->~Volume();h->release(h->context,p);return rc;}
    *empty={++next_id,v};*out=(void*)next_id;*info=v->info;
    return ok;
}
static int unmount(void*handle){
    LEASE;
    const Host h=v.h;int rc=v.failed?io:ok;
    *slot={};v.~Volume();h.release(h.context,&v);return rc;
}
static int describe(const Node&n,Entry*out){
    auto bytes=len(n.name);
    if(out->name){
        if(bytes>=out->name_capacity)return full;
        memcpy(out->name,n.name,bytes+1);
    }else if(out->name_capacity)return invalid;
    out->name_bytes=bytes;out->attributes=n.attrs;
    out->type=n.type;out->size_bytes=n.size;return ok;
}
static int stat(void*handle,const char*path,Entry*out){
    if(!out||out->structure_bytes<sizeof(Entry))return invalid;
    ACTIVE;Node n;TRY(v.find(path,n));return describe(n,out);
}
static int list(void*handle,const char*path,u32 index,Entry*out){
    if(!out||out->structure_bytes<sizeof(Entry))return invalid;
    ACTIVE;Node parent,n;TRY(v.find(path,parent));
    if(parent.type!=dir)return invalid;
    TRY(v.list(parent,index,n));return describe(n,out);
}
static int read(void*handle,const char*path,u64 offset,void*p,u32 size){
    ACTIVE;Node n;TRY(v.find(path,n));
    if(n.type!=file||offset>n.size||size>n.size-offset||(!p&&size))return invalid;
    return size?v.data(n,offset,p,size):ok;
}
static int edit(void*handle,const Change&ch){
    ACTIVE;
    if(readonly(v.h))return denied;
    if(v.plan_id||cancelled(v.h))return busy;
    if(!ch.path||!ch.path[0]||(ch.op==Edit::write&&((!ch.data&&ch.count)||ch.offset>UINT64_MAX-ch.count)))return invalid;
    return v.change(ch);
}
static int write(void*h,const char*p,u64 at,const void*data,u32 count){return edit(h,{Edit::write,p,nullptr,at,data,count});}
static int make(void*h,const char*p,u32 type){return edit(h,{Edit::create,p,nullptr,type});}
static int remove(void*h,const char*p){return edit(h,{Edit::unlink,p});}
static int rename(void*h,const char*p,const char*t){return t?edit(h,{Edit::rename,p,t}):invalid;}
static int truncate(void*h,const char*p,u64 size){return edit(h,{Edit::shrink,p,nullptr,size});}
static int query(void*handle,Info*out){
    if(!out||out->structure_bytes<sizeof(Info))return invalid;
    ACTIVE;*out=v.info;return ok;
}
static int label(void*handle,char*out,u32 cap,u32*size){
    if(size)*size=0;
    ACTIVE;return text(out,cap,size,v.label);
}
static int format(const Host*h,u32 variant,const char*name,u32 flags){
    if(!ifs_fs_host_v2_valid(h))return invalid;
    if(readonly(*h))return denied;
    LOCK;
    for(auto&s:slots)if(s.v)return busy;
    if(unsupported_target(*h)||flags||variant!=1||!Volume::fits(h->volume_bytes,h->logical_sector_bytes))return unsupported;
    if(cancelled(*h))return busy;
    return Volume::format(*h,name?name:"");
}
static int check(void*handle,u32 flags,u64*errors){
    if(!errors)return invalid;
    *errors=0;if(flags)return unsupported;
    ACTIVE;int rc=v.check();
    if(rc==corrupt)*errors=1;
    return rc;
}
static int map(void*handle,const char*path,u64 first,Extent*out,u32 cap,u32*written){
    if(!written)return invalid;
    *written=0;if(!cap||!out)return invalid;
    ACTIVE;Node n;TRY(v.find(path,n));
    Page page{first,out,cap};TRY(v.map(n,page));page.emit();*written=page.used;
    return page.used?ok:end;
}
static int allocation(void*handle,u64 at,Region*out,u32 cap,u32*written){
    if(!written)return invalid;
    *written=0;
    ACTIVE;
    if(!cap||!out||at>v.h.volume_bytes)return invalid;
    if(at==v.h.volume_bytes)return end;
    u32 used=0;
    while(at<v.h.volume_bytes&&used<cap){
        u64 stop=at;u32 type=v.region(at,stop);
        if(!type||stop<=at||stop>v.h.volume_bytes)return corrupt;
        out[used++]={at,stop-at,type,0};at=stop;
    }
    *written=used;return ok;
}
static int plan(void*handle,const char*path,u32 policy,void**out){
    if(!out)return invalid;
    *out=nullptr;if(policy!=0&&policy!=10)return invalid;
    ACTIVE;
    if(v.plan_id||next_id==UINTPTR_MAX||cancelled(v.h))return busy;
    Node n;TRY(v.find(path,n));int rc=v.plan(n,policy);
    if(rc){v.clear_plan();return rc;}
    v.plan_id=++next_id;v.executed=false;*out=(void*)next_id;return ok;
}
static int execute(void*handle,void*token,u64*moved){
    if(!moved)return invalid;
    *moved=0;ACTIVE;
    if(!token||v.plan_id!=uintptr_t(token)||v.executed)return invalid;
    if(readonly(v.h))return denied;
    if(cancelled(v.h))return busy;
    u64 count=0;TRY(v.execute(count));v.executed=true;*moved=count;return ok;
}
static int verify(void*handle,void*token){
    ACTIVE;
    if(!token||v.plan_id!=uintptr_t(token)||!v.executed)return invalid;
    return v.verify_plan();
}
static void release(void*handle,void*token){
    Gate gate;if(!gate.entered||!token)return;
    Slot*s=find(handle);if(!s||s->v->plan_id!=uintptr_t(token))return;
    s->v->clear_plan();s->v->plan_id=0;
}
static int recover(void*handle,u32 flags,u64*repaired){
    if(!repaired)return invalid;
    *repaired=0;
    if(flags)return unsupported;
    LEASE;
    if(readonly(v.h))return denied;
    if(v.failed)return io;
    if(v.plan_id||cancelled(v.h))return busy;
    return v.dirty?v.recover(*repaired):ok;
}
static int profile(Profile*p){
    if(!p||p->structure_bytes<sizeof(Profile))return invalid;
    *p=Volume::defaults;
    return ok;
}
constexpr IfsFsCoreOpsV2 core{{2,sizeof(core),7,0,IFS_FS_CORE_ALL},probe,mount,unmount,stat,list,read,write,make,remove,rename,truncate};
constexpr IfsFsVolumeOpsV2 volume{
    {2,sizeof(volume),3,0,IFS_FS_VOLUME_QUERY|IFS_FS_VOLUME_LABEL_GET|IFS_FS_VOLUME_CHECK|IFS_FS_VOLUME_FORMAT},
    query,label,nullptr,nullptr,nullptr,check,nullptr,nullptr,nullptr,format};
constexpr IfsFsDefragOpsV2 defrag{{2,sizeof(defrag),4,0,IFS_FS_DEFRAG_ALL},map,plan,execute,verify,recover,release};
constexpr IfsFsAllocationOpsV2 space{{2,sizeof(space),8,0,IFS_FS_ALLOCATION_MAP},allocation};
constexpr IfsFsFormatProfileOpsV2 geometry{{2,sizeof(geometry),9,0,IFS_FS_FORMAT_PROFILE_DEFAULT},profile};
#ifdef NATIVE_MODE
static int mode(void*handle,const char*path,Meta*m){
    if(!m||m->structure_bytes<sizeof(Meta))return invalid;
    ACTIVE;Node n;TRY(v.find(path,n));*m={sizeof(Meta),IFS_FS_METADATA_MODE|IFS_FS_METADATA_OWNER|IFS_FS_METADATA_GROUP};
    m->mode=n.mode;m->owner=n.uid;m->group=n.gid;return ok;
}
constexpr IfsFsMetadataOpsV2 metadata{{2,sizeof(metadata),2,0,IFS_FS_META_GET_MODE},mode};
#endif
constexpr const Group*groups[]={&core.header,&volume.header,&defrag.header,&space.header,&geometry.header,
#ifdef NATIVE_MODE
 &metadata.header
#endif
};
constexpr u64 mask(){
    u64 m=0;for(auto*g:groups)m|=IFS_FS_GROUP_BIT(g->group_id);return m;
}
const Group*group(u32 id,u32 lo,u32 hi){
    if(lo>2||hi<2)return nullptr;
    for(auto*g:groups)if(g->group_id==id)return g;
    return nullptr;
}
constexpr IfsPartitionModuleV2 api{{2,sizeof(IfsPartitionModuleV2),Volume::id,
    IFS_FS_PROFILE_HOSTED|IFS_FS_PROFILE_FREESTANDING|IFS_FS_PROFILE_FIRMWARE,mask(),group},
    IFS_PARTITION_V2_TAG,gpt::plan,gpt::create};
}
extern "C" __attribute__((visibility("default")))
const IfsFsModuleApiV2* infiltrator_filesystem_api_v2(){return &fs::api.base;}
