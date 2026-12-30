    static constexpr u32 utility=0x100,encrypted=0x4000,efs_max=65536;
    // Validate the field arrays without interpreting the host's certificate
    // store. A credential must be bound to the exact native $EFS value.
    static bool valid_efs(const u8*p,u32 n){
        if(n<76||n>efs_max||r32(p)!=n||(!r32(p+64)&&!r32(p+68)))return false;
        for(u32 j=64;j<=68;j+=4){
            u32 off=r32(p+j);if(!off)continue;
            if(off<76||off>n-4||off%4)return false;
            u32 fields=r32(p+off);off+=4;if(!fields)return false;
            for(u32 k=0;k<fields;k++){
                if(n-off<20)return false;
                auto df=p+off;u32 bytes=r32(df),cred=r32(df+4),size=r32(df+8),pos=r32(df+12);
                if(bytes<20||bytes>n-off||cred<20||cred>bytes-12||
                   pos<20||pos>bytes||!size||size>bytes-pos)return false;
                const u32 length=r32(df+cred);
                if(length<12||length>bytes-cred||(pos<cred+length&&cred<pos+size))return false;
                off+=bytes;
            }
        }
        return true;
    }
    // The trusted host owns certificate selection, authenticated key
    // unwrapping and generation. No private certificate key enters the SO.
    int efs_key(u32 id,bool create,EfsCipher&cipher,Buffer*envelope=nullptr,u64 proposed=0,
                LegacyEfs*legacy=nullptr,bool*import=nullptr)const{
        if(create&&!EfsCipher::available())return unsupported;
        u8 boot[512];TRY(read(0,boot,512));
        char scope[64]="efs-aes256/";u32 k=11;
        auto number=[&](u64 n){
            for(int i=60;i>=0;i-=4)scope[k++]="0123456789abcdef"[(n>>i)&15];
        };
        number(r64(boot+72));scope[k++]='/';number(create&&proposed?proposed:reference(rec(id)));
        SecretBuffer answer;TRY(answer.alloc(h,(legacy?48:32)+efs_max));u32 n=0;
        TRY(ifs_fs_host_credential_v2(&h,"ntfs",scope,create?IFS_FS_CREDENTIAL_NEW:
            IFS_FS_CREDENTIAL_AUTH,answer.p,answer.size,&n));
        if(create){
            if(n<=32||!valid_efs(answer.p+32,n-32))return denied;
            if(!envelope)return invalid;
            TRY(envelope->alloc(h,n-32,false));memcpy(envelope->p,answer.p+32,n-32);
        }else{
            Attr a=logical_attr(id,utility,"$EFS");Buffer existing;
            if(!a||a.size()>efs_max||a.size()>=n||r16(a.p+12))return denied;
            const u32 prefix=n-a.size();
            if(prefix!=32&&!(prefix==48&&legacy&&import))return denied;
            TRY(load(a,existing,efs_max));
            if(!valid_efs(existing.p,existing.size)||
               !same(existing.p,answer.p+prefix,existing.size))return denied;
            // A trusted host can explicitly identify a legacy FEK on
            // read. No second credential request or fallback on failure.
            if(prefix==48){
                const u32 bytes=r32(answer.p),alg=r32(answer.p+8);
                if(!((alg==0x6603&&bytes==24)||(alg==0x6604&&bytes==16))||
                   r32(answer.p+4)||r32(answer.p+12))return denied;
                for(u32 i=16+bytes;i<48;i++)if(answer.p[i])return denied;
                legacy->init(alg,answer.p+16);*import=true;return ok;
            }
        }
        if(!EfsCipher::available())return unsupported;
        cipher.init(answer.p);return ok;
    }
    // The last sector's encrypted padding lies outside the logical EOF.
    // Resolve the complete physical sector, but never return its slack.
    int efs_sector(Attr data,u64 off,u8*dst,const EfsCipher&cipher,const LegacyEfs*legacy=nullptr)const{
        if(!data||!data.remote()||r16(data.p+12)!=encrypted||off%512||off>=data.size())return corrupt;
        if(off>=data.initial()){memset(dst,0,512);return ok;}
        u64 physical=0;
        TRY(file_runs(data,[&](u64 v,u64 l,u64 blocks,bool hole){
            if(hole)return unsupported;
            if(off/g.C>=v&&off/g.C-v<blocks)physical=(l+off/g.C-v)*g.C+off%g.C;
            return ok;
        }));
        if(!physical)return corrupt;
        TRY(read(physical,dst,512));
        if(legacy)legacy->read_sector(dst,off);
        else cipher.sector(dst,off,false);
        if(data.initial()-off<512)memset(dst+(data.initial()-off),0,512-(data.initial()-off));
        return ok;
    }
    int read_efs(u32 id,Attr a,u64 offset,void*out,u32 length)const{
        if(!a||offset>a.size()||length>a.size()-offset)return invalid;
        EfsCipher cipher;LegacyEfs legacy;bool import=false;
        TRY(efs_key(id,false,cipher,nullptr,0,&legacy,&import));
        SecretBuffer page;TRY(page.alloc(h,512));
        while(length){
            if(cancelled(h))return busy;
            const auto skip=offset%512;const u32 take=min(length,512-skip);
            TRY(efs_sector(a,offset-skip,page.p,cipher,import?&legacy:nullptr));
            memcpy(out,page.p+skip,take);
            offset+=take;length-=take;out=(u8*)out+take;
        }
        return ok;
    }
    int efs_payload(EditSet&t,Builder&b,Attr old,const char*name,u64 size,
                    const Change&ch,const EfsCipher&cipher,bool encrypt){
        if(size>h.volume_bytes)return full;
        if(old&&r16(old.p+12)&&r16(old.p+12)!=encrypted)return unsupported;
        const u64 keep=old?min(old.size(),size):0;
        const u64 blocks=ceildiv(size,g.C);
        Spans spans;TRY(spans.init(h));
        TRY(allocate_runs(t.map.p,blocks,spans));
        const u32 pos=r32(b.r+24)-8;
        if(blocks)TRY(b.remote(stream,size,g.C,spans.list,spans.count,name));
        else if(encrypt)TRY(b.remote(stream,0,g.C,nullptr,0,name));
        else TRY(b.local(stream,nullptr,0,name));
        if(encrypt)w16(b.r+pos+12,encrypted);
        SecretBuffer page;TRY(page.alloc(h,g.C));
        // The EFS sector offset is logical across all physical runs.
        u64 k=0;
        for(u32 r=0;r<spans.count;r++)for(u64 j=0;j<spans.list[r].count;j++,k++){
            if(cancelled(h))return busy;
            memset(page.p,0,g.C);
            const u64 at=k*g.C;
            for(u32 j=0;j<g.C&&at+j<size;j+=512){
                auto q=page.p+j;const u64 off=at+j;
                if(off<keep){
                    const auto n=min(512,keep-off);
                    if(r16(old.p+12)==encrypted){
                        TRY(efs_sector(old,off,q,cipher));
                        if(n<512)memset(q+n,0,512-n);
                    }else TRY(transfer(old,off,q,n));
                }
                const u64 lo=max(off,ch.offset),hi=min(off+512,ch.offset+ch.count);
                if(lo<hi)memcpy(q+(lo-off),(const u8*)ch.data+(lo-ch.offset),hi-lo);
                if(encrypt)cipher.sector(q,off,true);
            }
            const u64 physical=(spans.list[r].at+j)*g.C;
            TRY(write(physical,page.p,g.C));TRY(verify(physical,page.p,g.C));
        }
        return retire(old,t.retired.p);
    }
    // Convert every DATA stream together, or replace just the stream
    // selected by old. Publish file flags, runlists and $EFS in one edit.
    int edit_efs(u32 id,const Change&ch,bool convert,bool encrypt,Attr old={},const char*name="",bool remove=false){
        auto record=rec(id);auto si=attr(record,standard);
        if(id<27||listed(id)||!si||si.size()<36||r16(record+22)&2||r64(record+32))return unsupported;
        u32 flags=r32(si.value()+32);
        if(flags&0xe01||!r16(record+18))return denied;
        if(bool(flags&encrypted)!=(convert ? !encrypt : true))return invalid;
        if(!convert&&!encrypt)return invalid;
        if(convert&&encrypt&&attr(record,utility,"$EFS"))return corrupt;
        TRY(prepare_writer());
        EfsCipher cipher;Buffer envelope;TRY(efs_key(id,convert&&encrypt,cipher,&envelope));
        const u32 links=r16(record+18);EditSet t;TRY(t.prepare(*this,1+links));TRY(t.add(*this,id));
        Builder b(t.record(0),g.R,id,r16(record+16),r16(record+22),links);
        StreamKey key{};if(*name)TRY(stream_key(name,key));
        bool add=!old&&!convert,header=convert&&encrypt;
        auto create_header=[&](){
            header=false;return stage_bytes(t,b,utility,"$EFS",envelope.p,envelope.size);
        };
        auto create_stream=[&](){
            add=false;return efs_payload(t,b,{},name,ch.offset+ch.count,ch,cipher,true);
        };
        TRY(visit(record,g.R,[&](Attr a){
            if(add&&(a.type()>stream||(a.type()==stream&&a.p[9]&&compare_stream(a,key)>0)))TRY(create_stream());
            if(header&&a.type()>=utility){
                if(a.type()==utility)return unsupported;
                TRY(create_header());
            }
            if(convert&&!encrypt&&a.type()==utility&&a.named("$EFS"))return retire(a,t.retired.p);
            if(a.type()!=stream||(!convert&&a.p!=old.p))return b.copy(a);
            if(r16(a.p+12)!=(flags&encrypted))return unsupported;
            if(remove)return retire(a,t.retired.p);
            char original[768]{};
            if(a.p[9])TRY(decode(a.p+r16(a.p+10),a.p[9],original,sizeof original));
            const u64 size=convert?a.size():ch.op==Edit::shrink?ch.offset:max(a.size(),ch.offset+ch.count);
            return efs_payload(t,b,a,original,size,ch,cipher,encrypt);
        }));
        if(add)TRY(create_stream());
        if(header)TRY(create_header());
        auto main=attr(b.r,stream);if(!main)return corrupt;
        auto info=attr(b.r,standard).value();const auto time=stamp(h);
        flags=encrypt?flags|encrypted:flags&~encrypted;
        w32(info+32,flags);w64(info+16,time);if(!convert)w64(info+8,time);
        TRY(visit(b.r,g.R,[&](Attr a){
            if(a.type()!=filename)return ok;
            if(!valid_name(a))return corrupt;
            auto fn=a.value();w32(fn+56,(r32(fn+56)&~encrypted)|(flags&encrypted));
            w64(fn+24,time);if(!convert)w64(fn+16,time);
            w64(fn+40,main.remote()?r64(main.p+40):0);w64(fn+48,main.size());return ok;
        }));
        TRY(refresh_names(t,id,b.r));return commit(t,convert&&encrypt);
    }
