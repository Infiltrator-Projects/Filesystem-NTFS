    // SPDX-License-Identifier: GPL-3.0-or-later
    // Resolve only read handles, on this volume. The caller's original
    // absolute path must pass the ordinary component rules. A relative
    // target may include dot segments, interpreted in order after each
    // preceding directory has actually been opened.
    int resolve_read(const char*path,Node&n)const{
        if(!path||*path!='/')return invalid;
        if(nt4||equal(path,"/"))return find(path,n);
        const u32 budget=creation.path_units;
        char name[768];u8 utf[510];u32 length=0,units=0;
        for(auto p=path;*p;){
            TRY(component(p,name));TRY(encode(name,utf,255,units));
            length+=1+units;if(length>budget)return invalid;
        }
        struct Directory{u32 id,units;};
        Buffer parents,work,target;
        TRY(parents.alloc(h,(budget/2+1)*sizeof(Directory),false));
        auto stack=(Directory*)parents.p;stack[0]={5,0};
        TRY(work.alloc(h,3*budget+1,false));
        auto next=(char*)work.p;
        memcpy(next,path+1,len(path));
        u32 depth=0,hops=0;
        while(*next){
            if(cancelled(h))return busy;
            u32 bytes=0;
            while(*next&&*next!='/'){
                if(bytes==765)return invalid;
                name[bytes++]=*next++;
            }
            name[bytes]=0;
            if(!bytes)return invalid;
            if(*next){
                ++next;if(!*next)return invalid;
            }
            if(equal(name,"."))continue;
            if(equal(name,"..")){
                if(!depth)return denied;
                --depth;continue;
            }
            TRY(encode(name,utf,255,units));
            const u32 total=stack[depth].units+1+units;
            if(total>budget)return invalid;
            u32 slot;TRY(lookup(stack[depth].id,name,slot));
            if(delete_pending(slot))return busy;
            if(hops&&!user_record(slot))return denied;
            TRY(node(slot,name,n));
            if(n.type==IFS_FS_ENTRY_LINK){
                if(!user_record(slot)||listed(slot)||++hops>32)return unsupported;
                if(hops==1)TRY(check_points());
                Buffer raw;TRY(current_point(slot,raw));
                const u32 tag=r32(raw.p);
                const bool windows=tag==0xa000000c;
                if(windows){
                    if(raw.size<20||r32(raw.p+16)!=1)return unsupported;
                }else if(tag!=lx_tag)return unsupported;
                TRY(target.alloc(h,24577,false));u32 size=0;
                TRY(decode_link(raw.p,raw.size,r16(rec(slot)+22)&2,(char*)target.p,target.size,&size));
                if(!size||target.p[0]=='/'||target.p[0]=='\\')return unsupported;
                for(u32 i=0;i<size;i++){
                    if(target.p[i]==':')return unsupported;
                    if(windows&&target.p[i]=='\\')target.p[i]='/';
                }
                // Preserve the unconsumed suffix. A second link may
                // resolve in a different directory from the first one.
                const u32 tail=len(next);
                if(size+(tail?1u:0u)+tail>=work.size)return invalid;
                if(tail)memmove(work.p+size+1,next,tail+1);
                memcpy(work.p,target.p,size);work.p[size]=tail?'/':0;
                next=(char*)work.p;continue;
            }
            if(logical_attr(slot,reparse))return corrupt;
            if(!*next)return ok;
            if(n.type!=dir)return invalid;
            stack[++depth]={slot,total};
        }
        return node(stack[depth].id,"/",n);
    }
