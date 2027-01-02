// SPDX-License-Identifier: GPL-3.0-or-later
#include "volume.hpp"
#include "gpt.hpp"
#include "filesystem_identity_v2.h"
namespace fs {
// Non-blocking gate prevents a recursive host callback from invalidating
// an active lease. Never interpret a caller's opaque token as a pointer.
struct Gate {
    static inline bool held=false;
    bool entered=!__atomic_test_and_set(&held,__ATOMIC_ACQUIRE);
    ~Gate(){if(entered)__atomic_clear(&held,__ATOMIC_RELEASE);}
};
struct Slot {uintptr_t id;Volume*v;OpenFile*first;u8*options;};
static constinit Slot slots[32]{};
static uintptr_t next_id;
static Slot*find(void*handle){
    for(auto&s:slots)if(s.v&&s.id==uintptr_t(handle))return &s;
    return nullptr;
}
#define LOCK Gate gate; if(!gate.entered)return busy
#define LEASE LOCK;Slot*slot=find(handle);if(!slot)return invalid;Volume&v=*slot->v
#define ACTIVE LEASE;TRY(v.available())
static bool unsupported_target(const Host&h){
    // Keep paths in UTF-8. Only explicit NTFS options select an OEM
    // policy for the DOS namespace and the legacy EA name bytes.
    Volume::CreationPolicy policy;
    return ifs_fs_host_legacy_codepage_v2(&h)||(h.capabilities&IFS_FS_HOST_MEMBERS)||
           !Volume::creation_policy(h,policy);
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
    // The host can release its creation token after mount. Its copy
    // belongs to the lease and survives volume reconstruction on resize.
    u8*options=nullptr;int rc=ok;
    if(h->structure_bytes>=IFS_FS_HOST_V2_OPTIONS_BYTES&&h->options_bytes){
        options=(u8*)h->allocate(h->context,h->options_bytes);
        if(!options)rc=nomem;
        else{
            memcpy(options,h->options_data,h->options_bytes);
            v->h.options_format_id=Volume::id;v->h.options_data=options;
            if(!Volume::creation_policy(v->h,v->creation))rc=unsupported;
        }
    }
    if(!rc)rc=v->open(true);
    if(rc){
        v->~Volume();if(options)h->release(h->context,options);
        h->release(h->context,p);return rc;
    }
    *empty={++next_id,v,nullptr,options};v->handles=&empty->first;
    *out=(void*)next_id;*info=v->info;
    return ok;
}
static int unmount(void*handle){
    LEASE;
    if(slot->first)return busy;
    const Host h=v.h;int rc=v.failed?io:ok;
    auto options=slot->options;*slot={};v.~Volume();
    if(options)h.release(h.context,options);
    h.release(h.context,&v);return rc;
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
    if(v.conflicts(n.id,1))return busy;
    return size?v.data(n,offset,p,size):ok;
}
static int edit(void*handle,const Change&ch){
    ACTIVE;
    if(readonly(v.h))return denied;
    if(v.plan_id||cancelled(v.h))return busy;
    if(!ch.path||!ch.path[0]||(ch.op==Edit::write&&((!ch.data&&ch.count)||ch.offset>UINT64_MAX-ch.count)))return invalid;
    // Ordinary mounts retain the existing deny-delete policy.
    if(ch.op==Edit::unlink&&slot->first&&!v.creation.share_delete){
        Node n;TRY(v.find(ch.path,n));
        for(auto f=slot->first;f;f=f->next)if(f->ref==reference(v.rec(n.id)))return busy;
    }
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
static int set_label(void*handle,const char*name){
    if(!name)return invalid;
    ACTIVE;
    if(readonly(v.h))return denied;
    if(v.plan_id||cancelled(v.h))return busy;
    return v.set_label(name);
}
static int resize_volume(void*handle,u64 bytes,u32 flags){
    if(flags)return unsupported;
    ACTIVE;
    if(readonly(v.h))return denied;
    if(v.plan_id||cancelled(v.h))return busy;
    if(!bytes||bytes>v.h.volume_bytes||bytes%v.h.logical_sector_bytes)return invalid;
    // Prepare and validate against fresh on-disk structures. Keep the
    // old session untouched until a new generation is durable.
    Volume edit(v.h);
    TRY(edit.open());TRY(edit.available());
    TRY(edit.resize_volume(v,bytes));
    if(!v.failed)return ok;
    const Host host=v.h;const auto creation=v.creation;
    v.~Volume();auto*next=new(&v)Volume(host);next->creation=creation;next->handles=&slot->first;
    int rc=next->open();
    if(!rc)rc=next->available();
    if(rc)next->failed=true;
    return rc;
}
static int sync(void*handle){
    ACTIVE;
    if(readonly(v.h))return denied;
    if(v.creation.delay_atime)for(auto f=slot->first;f;f=f->next)
        if(f->access_ns)TRY(v.save_access(f->ref));
    return v.flush();
}
static int format(const Host*h,u32 variant,const char*name,u32 flags){
    if(!ifs_fs_host_v2_valid(h))return invalid;
    if(readonly(*h))return denied;
    LOCK;
    for(auto&s:slots)if(s.v)return busy;
    if(flags&&(variant!=Volume::ntfs31||flags<4096||flags>2*MiB||!power(flags)))return unsupported;
    const bool nt351=variant==Volume::ntfs12&&h->structure_bytes>=IFS_FS_HOST_V2_OPTIONS_BYTES&&
        h->options_bytes==5&&ifs_fs_format_id_equal(h->options_format_id,Volume::id)&&same(h->options_data,"nt351",5);
    const bool logged=variant==Volume::ntfs31&&h->structure_bytes>=IFS_FS_HOST_V2_OPTIONS_BYTES&&
        h->options_bytes==11&&ifs_fs_format_id_equal(h->options_format_id,Volume::id)&&
        h->options_data&&same(h->options_data,"logresident",11);
    if((h->structure_bytes>=IFS_FS_HOST_V2_OPTIONS_BYTES&&h->options_bytes&&!nt351&&!logged)||ifs_fs_host_legacy_codepage_v2(h)||(h->capabilities&IFS_FS_HOST_MEMBERS)||
       !Volume::format_version(variant)||!Volume::fits(h->volume_bytes,h->logical_sector_bytes))return unsupported;
    if((variant==Volume::ntfs11||nt351)&&h->logical_sector_bytes!=512)return unsupported;
    if(cancelled(*h))return busy;
    return Volume::format(*h,name?name:"",variant,flags,nt351);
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
        u64 stop=at;u32 type=0;TRY(v.region(at,stop,type));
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
// Repair uses only recovery states proved by the format-specific ownership
// audit. A clean repair request checks the current disk without writing.
static int repair(void*handle,u32 flags,u64*repairs){
    if(!repairs)return invalid;
    *repairs=0;if(flags&&flags!=2&&flags!=4&&flags!=8&&flags!=16&&flags!=32&&flags!=64&&flags!=128&&flags!=256)return unsupported;
    LEASE;
    if(readonly(v.h))return denied;
    if(v.failed)return io;
    if(v.plan_id||cancelled(v.h))return busy;
    if(flags){
        if(v.dirty||slot->first)return busy;
        Volume edit(v.h);TRY(edit.open());TRY(edit.available());
        if(flags==128||flags==256)return edit.restore_quotas(v,*repairs,flags==256);
        if(flags==64)return edit.finish_quota_deletes(v,*repairs);
        if(flags==8||flags==16||flags==32)return edit.restore_key(v,*repairs,flags);
        if(flags==4)return edit.upgrade_case(v,*repairs);
        return edit.pin_defects(v,*repairs);
    }
    if(!v.dirty)return v.repair_secondary(*repairs);
    TRY(v.recover(*repairs,true));
    return v.check();
}
// Read every sector in this partition and verify the native metadata.
// Neither format supplies a general content checksum for ordinary files.
static int scrub(void*handle,u32 flags,u64*errors){
    if(!errors)return invalid;
    *errors=0;if(flags&&flags!=2)return unsupported;
    ACTIVE;
    if(v.plan_id||cancelled(v.h))return busy;
    int rc=v.check();
    if(rc){if(rc==corrupt||rc==io)*errors=1;return rc;}
    if(flags==2){
        Volume view(v.h);TRY(view.open());TRY(view.available());TRY(view.verify_free_view(v));
        Buffer found;u64 count=0;TRY(view.scan_free(found,count));
        *errors=count;return count?io:ok;
    }
    Buffer data;TRY(data.alloc(v.h,256*1024,false));
    for(u64 pos=0;pos<v.h.volume_bytes;){
        if(cancelled(v.h))return busy;
        const u32 n=min(v.h.volume_bytes-pos,data.size);
        rc=v.read(pos,data.p,n);
        if(rc){if(rc==io||rc==corrupt)*errors=1;return rc;}
        pos+=n;
    }
    return ok;
}
static int trim(void*handle,u64 offset,u64 length){
    ACTIVE;
    const auto&h=v.h;
    if(readonly(h))return denied;
    if(!h.discard||!(h.capabilities&IFS_FS_HOST_DISCARD))return unsupported;
    if(!length||offset>h.volume_bytes||length>h.volume_bytes-offset)return invalid;
    if(v.plan_id||cancelled(h))return busy;
    const u64 unit=h.physical_sector_bytes;
    const u64 chunk=h.maximum_transfer_bytes/unit*unit;
    if(!chunk)return unsupported;
    TRY(v.flush());
    Volume snapshot(h);TRY(snapshot.open());
    if(snapshot.dirty)return busy;
    TRY(snapshot.prepare_writer());
    if(snapshot.g.C!=v.g.C||snapshot.g.clusters!=v.g.clusters||
       snapshot.g.mft!=v.g.mft||snapshot.g.mirror!=v.g.mirror||
       snapshot.bitmap.size!=v.bitmap.size||!same(snapshot.bitmap.p,v.bitmap.p,v.bitmap.size))return corrupt;
    // Intersect with the requested byte range, rounding inward. Never
    // discard a partial physical sector or either end of the boot area.
    const auto limit=min(offset+length,h.volume_bytes-h.logical_sector_bytes);
    for(u64 pos=max(offset,8192);pos<limit;){
        if(cancelled(h))return busy;
        u64 end=0;
        u32 state=0;TRY(snapshot.region(pos,end,state));
        if(end<=pos||end>h.volume_bytes)return corrupt;
        if(state==IFS_FS_SPACE_FREE){
            u64 begin=align(pos,unit);
            const auto last=min(end,limit)/unit*unit;
            while(begin<last){
                if(cancelled(h))return busy;
                const u64 bytes=min(last-begin,chunk);
                if(h.discard(h.context,begin,bytes))return io;
                begin+=bytes;
            }
        }
        pos=end;
    }
    return v.flush();
}
static int profile(Profile*p){
    if(!p||p->structure_bytes<sizeof(Profile))return invalid;
    *p=Volume::defaults;
    return ok;
}
static int identify_format_v2(const IfsFsHostRuntimeV2 *h)
{
    uint8_t b[8];
    int rc = ifs_id_read(h, 3u, b, sizeof b);
    if (rc) return rc;
    return ifs_id_bytes(b, "NTFS    ", 8) ? IFS_FS_OK : IFS_FS_NOT_FOUND;
}

constexpr IfsFsIdentityCoreV2 core{
    {
        {2,sizeof(core),7,0,IFS_FS_CORE_ALL},probe,mount,unmount,stat,list,read,write,make,remove,rename,truncate
    },
    IFS_FS_IDENTITY_TAG_V2, identify_format_v2
};
constexpr IfsFsVolumeOpsV2 volume{
    {2,sizeof(volume),3,0,IFS_FS_VOLUME_QUERY|IFS_FS_VOLUME_LABEL_GET|IFS_FS_VOLUME_LABEL_SET|IFS_FS_VOLUME_SYNC|IFS_FS_VOLUME_RESIZE|IFS_FS_VOLUME_CHECK|IFS_FS_VOLUME_FORMAT|
     IFS_FS_VOLUME_REPAIR|IFS_FS_VOLUME_SCRUB|IFS_FS_VOLUME_TRIM},
    query,label,set_label,sync,resize_volume,check,repair,scrub,trim,format};
constexpr IfsFsDefragOpsV2 defrag{{2,sizeof(defrag),4,0,IFS_FS_DEFRAG_ALL},map,plan,execute,verify,recover,release};
constexpr IfsFsAllocationOpsV2 space{{2,sizeof(space),8,0,IFS_FS_ALLOCATION_MAP},allocation};
constexpr IfsFsFormatProfileOpsV2 geometry{{2,sizeof(geometry),9,0,IFS_FS_FORMAT_PROFILE_DEFAULT},profile};
static int list_stream(void*handle,const char*path,u32 index,char*out,u32 cap,u32*size){
    if(!size)return invalid;
    *size=0;
    ACTIVE;Node n;TRY(v.find(path,n));
    return v.stream_name(n,index,out,cap,size);
}
static int read_stream(void*handle,const char*path,const char*name,u64 at,void*out,u32 count,u32*got){
    if(!got)return invalid;
    *got=0;
    if(!out&&count)return invalid;
    ACTIVE;Node n;TRY(v.find(path,n));return v.stream_read(n,name,at,out,count,got);
}
static int modify_stream(void*handle,const char*path,const char*name,u64 off,const void*data,u32 count,bool remove){
    ACTIVE;
    if(readonly(v.h))return denied;
    if(v.plan_id||cancelled(v.h))return busy;
    if((!data&&count)||off>UINT64_MAX-count||(!count&&off))return invalid;
    Node n;TRY(v.find(path,n));return v.stream_edit(n,name,off,data,count,remove);
}
static int write_stream(void*h,const char*path,const char*name,u64 off,const void*data,u32 count,u32*written){
    if(!written)return invalid;
    *written=0;TRY(modify_stream(h,path,name,off,data,count,false));*written=count;return ok;
}
static int remove_stream(void*h,const char*path,const char*name){
    return modify_stream(h,path,name,0,nullptr,0,true);
}
static int get_times(void*handle,const char*path,Meta*m){
    if(!m||m->structure_bytes<sizeof(Meta))return invalid;
    ACTIVE;Node n;TRY(v.find(path,n));return v.get_meta(n,*m);
}
static int set_times(void*handle,const char*path,const Meta*m){
    if(!m||m->structure_bytes<sizeof(Meta))return invalid;
    ACTIVE;
    if(readonly(v.h))return denied;
    if(v.plan_id||cancelled(v.h))return busy;
    Node n;TRY(v.find(path,n));TRY(v.set_meta(n,*m));
    if(v.creation.delay_atime&&(m->mask&IFS_FS_METADATA_ACCESSED))v.discard_access(reference(v.rec(n.id)));
    return ok;
}
static int symlink(void*h,const char*path,const char*target){
    return target&&*target?edit(h,{Edit::create,path,target,file}):invalid;
}
static int readlink(void*handle,const char*path,char*out,u32 cap,u32*size){
    if(!size)return invalid;
    *size=0;
    if(!out||!cap)return invalid;
    ACTIVE;Node n;TRY(v.find(path,n));
    return v.link_target(n,out,cap,size);
}
static int hardlink(void*h,const char*existing,const char*target){
    return target?edit(h,{Edit::hardlink,existing,target}):invalid;
}
static int get_property(void*handle,const char*path,const char*key,void*out,u32 cap,u32*size){
    if(!key||!size||(!out&&cap))return invalid;
    *size=0;ACTIVE;Node n;TRY(v.find(path,n));
    if(equal(key,Volume::case_key)){
        if(n.type!=dir)return invalid;
        auto si=v.case_information(n.id);if(!si)return unsupported;
        *size=4;if(cap<4)return full;
        w32((u8*)out,r32(si.value()+40));return ok;
    }
    if(equal(key,Volume::manager_key)||equal(key,Volume::txf_key)||equal(key,Volume::repair_key))
        return v.maintenance_info(n,key,out,cap,size);
    if(auto type=Volume::historical_type(key))return v.read_historical(n.id,type,out,cap,size);
    if(equal(key,Volume::quota_policy)||equal(key,Volume::quota_rows)||equal(key,Volume::quota_file))
        return v.quota_query(n,key,out,cap,size);
    if(equal(key,Volume::usn_control)||equal(key,"system.ntfs_usn")||
       (len(key)>=sizeof(Volume::usn_cursor)-1&&same(key,Volume::usn_cursor,sizeof(Volume::usn_cursor)-1)))
        return v.journal_query(n,key,out,cap,size);
    if(equal(key,"system.ntfs_allocation_size")||equal(key,"system.ntfs_valid_data_length")){
        if(!v.user_record(n.id)||n.type!=file)return denied;
        const auto a=v.logical_attr(n.id,stream);if(!a)return missing;
        *size=8;if(cap<8)return full;
        if(a.remote()&&a.mapped()&&r16(a.p+32)<72)return corrupt;
        const u64 used=a.remote()?r64(a.p+(a.mapped()?64:40)):align(a.size(),8);
        w64((u8*)out,equal(key,"system.ntfs_allocation_size")?used:a.initial());return ok;
    }
    if(equal(key,"system.ntfs_file_reference")){
        if(!v.user_record(n.id))return denied;
        *size=8;if(cap<8)return full;
        w64((u8*)out,reference(v.rec(n.id)));return ok;
    }
    if(equal(key,"system.ntfs_object_id"))return v.read_object(n.id,false,out,cap,size);
    if(equal(key,"system.ntfs_object_id_extended"))return v.read_object(n.id,true,out,cap,size);
    if(equal(key,"system.ntfs_dos_name"))return v.read_alias(path,n.id,out,cap,size);
    if(equal(key,"system.ntfs_ea"))return v.read_eas(n.id,out,cap,size);
    if(equal(key,"system.ntfs_efsinfo")){
        auto a=v.logical_attr(n.id,Volume::utility,"$EFS");if(!a)return missing;
        if(a.size()>Volume::efs_max)return unsupported;
        *size=a.size();if(cap<*size)return full;
        return v.transfer(a,0,out,*size);
    }
    const bool lx=equal(key,Volume::lx_key);
    if(v.nt4||(!lx&&!equal(key,"system.ntfs_reparse_data")))return unsupported;
    auto a=v.logical_attr(n.id,reparse);if(!a)return missing;
    if(a.size()<8||a.size()>16384)return corrupt;
    if(lx){
        if(a.initial()!=a.size()||r16(a.p+12))return corrupt;
        Buffer raw;TRY(v.load(a,raw,16384));
        if(r32(raw.p)!=Volume::lx_tag)return missing;
        TRY(Volume::lx_target(raw.p,raw.size,r16(v.rec(n.id)+22)&2));
        *size=raw.size-12;if(cap<*size)return full;
        memcpy(out,raw.p+12,*size);return ok;
    }
    *size=a.size();if(cap<*size)return full;
    return v.transfer(a,0,out,*size);
}
static int set_property(void*handle,const char*path,const char*key,const void*data,u32 bytes,u32 flags){
    if(!key||(!data&&bytes))return invalid;
    if(equal(key,Volume::case_key)){
        if(flags||!data||bytes!=4)return invalid;
        ACTIVE;
        if(readonly(v.h))return denied;
        if(slot->first||v.plan_id||cancelled(v.h))return busy;
        Node n;TRY(v.find(path,n));return v.set_directory_case(n,r32((const u8*)data));
    }
    if(equal(key,"system.ntfs_valid_data_length")){
        ACTIVE;
        if(readonly(v.h))return denied;
        if(!v.creation.resident_log)return unsupported;
        if(flags||!data||bytes!=8)return invalid;
        if(slot->first||v.plan_id||cancelled(v.h))return busy;
        Node n;TRY(v.find(path,n));
        if(n.type!=file||!v.user_record(n.id))return denied;
        TRY(v.prepare_writer());
        auto a=v.logical_attr(n.id,stream);
        if(!a||!a.remote()||v.listed(n.id)||r16(a.p+12))return unsupported;
        const u64 valid=r64((const u8*)data);
        if(valid<=a.initial()||valid>a.size())return invalid;
        return v.log_stream_change(n.id,a,a.size(),nullptr,0,nullptr,false,true,valid);
    }
    if(auto type=Volume::historical_type(key)){
        if(flags)return unsupported;
        ACTIVE;
        if(readonly(v.h))return denied;
        if(v.plan_id||cancelled(v.h))return busy;
        Node n;TRY(v.find(path,n));
        return v.replace_historical(n.id,type,data,bytes);
    }
    if(equal(key,Volume::quota_policy)||equal(key,Volume::quota_rows)){
        if(flags)return unsupported;
        ACTIVE;
        if(readonly(v.h))return denied;
        if(slot->first||v.plan_id||cancelled(v.h))return busy;
        Node root;TRY(v.find(path,root));
        return v.configure_quota(root,key,data,bytes);
    }
    if(equal(key,Volume::usn_control)){
        if(flags)return unsupported;
        ACTIVE;
        if(readonly(v.h))return denied;
        if(slot->first||v.plan_id||cancelled(v.h))return busy;
        Node root;TRY(v.find(path,root));
        return v.configure_journal(root,data,bytes);
    }
    const bool dos=equal(key,"system.ntfs_dos_name"),ea=equal(key,"system.ntfs_ea");
    const bool object=equal(key,"system.ntfs_object_id"),extended=equal(key,"system.ntfs_object_id_extended");
    const bool ensure=equal(key,"system.ntfs_object_id_ensure"),patch=equal(key,"system.ntfs_ea_update");
    const bool reserve=equal(key,"system.ntfs_allocation_size"),zero=equal(key,"system.ntfs_zero_data");
    const bool detach=equal(key,"system.ntfs_reparse_remove"),lx=equal(key,Volume::lx_key);
    if(flags||(!lx&&!detach&&!reserve&&!zero&&!ensure&&!patch&&!dos&&!ea&&!object&&!extended&&!equal(key,"system.ntfs_reparse_data")))return unsupported;
    if(ensure&&bytes)return invalid;
    if(!ensure&&!dos&&!ea&&!object&&!extended&&!data)return invalid;
    ACTIVE;
    if(readonly(v.h))return denied;
    if(v.plan_id||cancelled(v.h))return busy;
    Node n;TRY(v.find(path,n));
    if(reserve||zero){
        if(n.type!=file||!v.user_record(n.id))return denied;
        if(bytes!=(reserve?8u:16u))return invalid;
        auto raw=(const u8*)data;const auto first=r64(raw),end=zero?r64(raw+8):first;
        if(end>INT64_MAX||first>end)return invalid;
        return v.change({reserve?Edit::reserve:Edit::zero,path,nullptr,first,nullptr,0,end});
    }
    Volume::UsnScope reason(v.usn_reason,ensure||object||extended?0x80000:
                            patch||ea?0x400:dos?0x800:0x100000);
    if(lx)return v.set_lx_link(n,data,bytes);
    if(ensure)return v.ensure_object(n);
    if(patch)return v.update_eas(n.id,(const u8*)data,bytes);
    if(object||extended)return v.write_object(n,(const u8*)data,bytes,extended);
    if(dos)return v.write_alias(path,n.id,(const u8*)data,bytes);
    if(ea)return v.write_eas(n.id,(const u8*)data,bytes);
    return v.attach_link(n,(const u8*)data,bytes,detach);
}
static int get_acl(void*handle,const char*path,void*out,u32 cap,u32*size){
    if(!size||(!out&&cap))return invalid;
    *size=0;ACTIVE;Node n;TRY(v.find(path,n));
    return v.security_data(n.id,out,cap,size);
}
static int set_acl(void*handle,const char*path,const void*data,u32 size){
    ACTIVE;
    if(readonly(v.h))return denied;
    if(v.plan_id||cancelled(v.h))return busy;
    Volume::UsnScope reason(v.usn_reason,0x8000);
    Node n;TRY(v.find(path,n));return v.change_security(n.id,(const u8*)data,size);
}
constexpr IfsFsMetadataOpsV2 metadata{{2,sizeof(metadata),2,0,
    IFS_FS_META_GET_TIMES|IFS_FS_META_SET_TIMES|IFS_FS_META_HARDLINK|IFS_FS_META_SYMLINK|IFS_FS_META_READLINK|
    IFS_FS_META_GET_ACL|IFS_FS_META_SET_ACL|IFS_FS_META_GET_XATTR|IFS_FS_META_SET_XATTR},
    get_times,set_times,symlink,readlink,hardlink,get_property,set_property,get_acl,set_acl};
constexpr IfsFsStreamsOpsV2 streams{{2,sizeof(streams),5,0,IFS_FS_STREAM_ALL},list_stream,read_stream,write_stream,remove_stream};
#include "handles.hpp"
constexpr const Group*groups[]={&core.base.header,&handles.header,&volume.header,&defrag.header,&space.header,&geometry.header,
                                 &metadata.header,&streams.header};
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
