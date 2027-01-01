// SPDX-License-Identifier: GPL-3.0-or-later
// Included after the core entry points, inside namespace fs. A token belongs
// to one mount. Retain only the FILE reference across record and index moves.
static OpenFile** open_slot(Slot&s,void*token){
    auto p=&s.first;
    while(*p&&(*p)->token!=uintptr_t(token))p=&(*p)->next;
    return p;
}
static int close_token(void*handle,void*token,bool directory){
    LEASE;
    auto p=open_slot(*slot,token);
    if(!*p||(*p)->directory!=directory)return invalid;
    auto old=*p;int rc=ok;
    if(old->pending){
        bool last=true;
        for(auto f=slot->first;f;f=f->next)
            if(f!=old&&f->ref==old->ref){last=false;break;}
        if(last){
            rc=v.available();
            if(!rc){
                if(v.plan_id||cancelled(v.h))return busy;
                // Resolve the remaining name by sequence-qualified FILE
                // reference, including after a parent directory move.
                rc=v.change({Edit::unlink,nullptr},old->ref);
                if(rc==busy&&!v.failed)return busy;
            }
        }
    }
    if(!directory&&!old->pending&&old->access_ns){
        auto other=slot->first;
        while(other&&(other==old||other->ref!=old->ref))other=other->next;
        if(other)other->access_ns=max(other->access_ns,old->access_ns);
        else{
            rc=v.save_access(old->ref);
            if(rc==busy&&!v.failed)return busy;
        }
    }
    *p=old->next;old->~OpenFile();v.h.release(v.h.context,old);
    return rc;
}
static int open_token(void*handle,const char*path,u32 flags,void**out,bool directory){
    if(!out)return invalid;
    *out=nullptr;
    if(!path||!*path||!ifs_fs_open_flags_valid(flags))return invalid;
    ACTIVE;
    if(next_id==UINTPTR_MAX||cancelled(v.h))return busy;
    const bool writable=flags&IFS_FS_OPEN_WRITE;
    if(writable&&readonly(v.h))return denied;
    if(writable&&v.plan_id)return busy;
    u32 access=flags&(IFS_FS_OPEN_READ|IFS_FS_OPEN_WRITE),sharing=7;
    if(!directory&&v.creation.share_modes&&len(path)>=6&&same(path,"share:",6)){
        path+=6;
        if(*path<'0'||*path>'7')return invalid;
        sharing=*path++-'0';
        if(*path=='d'){access|=4;++path;}
        if(*path!=':'||!path[1])return invalid;
        ++path;
        if((access&4)&&readonly(v.h))return denied;
    }
    const bool native=*path!='/';
    if(native&&(flags&IFS_FS_OPEN_CREATE))return invalid;
    Node n;
    const bool follow=v.creation.follow_links&&flags==IFS_FS_OPEN_READ;
    int state=native?v.by_id(path,n):follow?v.resolve_read(path,n):v.find(path,n);
    if(state&&!(state==missing&&(flags&IFS_FS_OPEN_CREATE)))return state;
    if(!state){
        if(v.delete_pending(n.id)||v.conflicts(n.id,access,sharing))return busy;
        if((flags&IFS_FS_OPEN_EXCLUSIVE)&&(flags&IFS_FS_OPEN_CREATE))return exists;
        if(n.type==IFS_FS_ENTRY_LINK)return unsupported;
        if(n.type!=(directory?dir:file))return invalid;
        if(writable&&(!v.user_record(n.id)||(n.attrs&1)))return denied;
    }
    auto storage=v.h.allocate(v.h.context,sizeof(OpenFile));if(!storage)return nomem;
    int rc=ok;
    if(state==missing){
        rc=v.change({Edit::create,path,nullptr,file});
        if(!rc)rc=v.find(path,n);
    }else if(flags&IFS_FS_OPEN_TRUNCATE){
        rc=v.change({Edit::shrink,nullptr},reference(v.rec(n.id)));
    }
    if(rc){v.h.release(v.h.context,storage);return rc;}
    slot->first=new(storage)OpenFile{slot->first,++next_id,reference(v.rec(n.id)),flags,0,directory};
    slot->first->access=access;slot->first->sharing=sharing;
    *out=(void*)next_id;return ok;
}
static int file_open(void*h,const char*p,u32 f,void**out){return open_token(h,p,f,out,false);}
static int file_close(void*h,void*t){return close_token(h,t,false);}
static int dir_open(void*h,const char*p,void**out){return open_token(h,p,IFS_FS_OPEN_READ,out,true);}
static int dir_close(void*h,void*t){return close_token(h,t,true);}
static int dir_next(void*handle,void*token,Entry*out){
    if(!out||out->structure_bytes<sizeof(Entry))return invalid;
    ACTIVE;auto f=*open_slot(*slot,token);
    if(!f||!f->directory)return invalid;
    Node parent,n;TRY(v.live_node(f->ref,parent));
    if(parent.type!=dir)return invalid;
    TRY(v.list(parent,f->position,n));TRY(describe(n,out));
    ++f->position;return ok;
}
static int file_read(void*handle,void*token,u64 off,void*dst,u32 cap,u32*got){
    if(!got)return invalid;
    *got=0;if(cap&&!dst)return invalid;
    ACTIVE;auto f=*open_slot(*slot,token);
    if(!f||f->directory)return invalid;
    if(!(f->flags&IFS_FS_OPEN_READ))return denied;
    Node n;TRY(v.live_node(f->ref,n));if(n.type!=file)return unsupported;
    if(off>=n.size||!cap)return ok;
    const u32 take=min(n.size-off,cap);
    TRY(v.data(n,off,dst,take));*got=take;
    if(v.creation.delay_atime&&!readonly(v.h)&&!f->pending&&v.user_record(n.id)&&
       !(n.attrs&(0x401|Volume::encrypted))&&!v.listed(n.id)){
        const auto at=now(v.h);
        if(at<=INT64_MAX)f->access_ns=max(f->access_ns,at-at%100);
    }
    return ok;
}
static int file_modify(void*handle,void*token,const Change&ch){
    ACTIVE;auto f=*open_slot(*slot,token);
    if(!f||f->directory)return invalid;
    if(!(f->flags&IFS_FS_OPEN_WRITE)||readonly(v.h))return denied;
    if(v.plan_id||cancelled(v.h))return busy;
    Node n;TRY(v.live_node(f->ref,n));if(n.type!=file)return unsupported;
    if(ch.op==Edit::write&&!ch.count)return ok;
    return v.change(ch,f->ref);
}
static int file_write(void*h,void*t,u64 off,const void*src,u32 bytes,u32*done){
    if(!done)return invalid;
    *done=0;if((bytes&&!src)||off>UINT64_MAX-bytes)return invalid;
    TRY(file_modify(h,t,{Edit::write,nullptr,nullptr,off,src,bytes}));
    *done=bytes;return ok;
}
static int file_resize(void*h,void*t,u64 size){return file_modify(h,t,{Edit::shrink,nullptr,nullptr,size});}
static int file_sync(void*handle,void*token,u32 flags){
    if(flags&~IFS_FS_SYNC_ALL)return invalid;
    ACTIVE;auto f=*open_slot(*slot,token);if(!f||f->directory)return invalid;
    Node n;TRY(v.live_node(f->ref,n));
    if(!(flags&IFS_FS_SYNC_DATA_ONLY))TRY(v.save_access(f->ref));
    return readonly(v.h)?ok:v.flush();
}
constexpr IfsFsHandlesV2 handles{{2,sizeof(handles),IFS_FS_GROUP_HANDLES,0,IFS_FS_HANDLE_ALL},
    file_open,file_close,file_read,file_write,file_resize,file_sync,dir_open,dir_next,dir_close};
