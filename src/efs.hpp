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
        // The early FILE header has no record number at offset 44.
        // Bind the credential to the actual MFT slot and sequence.
        const u64 identity=create&&proposed?proposed:((u64(r16(rec(id)+16))<<48)|id);
        number(r64(boot+72));scope[k++]='/';number(identity);
        SecretBuffer answer;TRY(answer.alloc(h,(legacy?52:32)+efs_max));u32 n=0;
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
            if(prefix!=32&&!((prefix==48||prefix==52)&&legacy&&import))return denied;
            TRY(load(a,existing,efs_max));
            if(!valid_efs(existing.p,existing.size)||
               !same(existing.p,answer.p+prefix,existing.size))return denied;
            // The original 48-byte descriptor grants import only. For
            // existing legacy files a trusted host may additionally
            // grant FILE_WRITE_DATA. Nothing is stored in the volume.
            if(prefix==48||prefix==52){
                if(prefix==52&&r32(answer.p+48)!=2)return denied;
                legacy->write_data=prefix==52;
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
                    const Change&ch,const EfsCipher&cipher,bool encrypt,const LegacyEfs*legacy){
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
                        TRY(efs_sector(old,off,q,cipher,legacy));
                        if(n<512)memset(q+n,0,512-n);
                    }else TRY(transfer(old,off,q,n));
                }
                const u64 lo=max(off,ch.offset),hi=min(off+512,ch.offset+ch.count);
                if(lo<hi)memcpy(q+(lo-off),(const u8*)ch.data+(lo-ch.offset),hi-lo);
                if(encrypt){
                    if(legacy)legacy->write_sector(q,off);
                    else cipher.sector(q,off,true);
                }
            }
            const u64 physical=(spans.list[r].at+j)*g.C;
            TRY(write(physical,page.p,g.C));TRY(verify(physical,page.p,g.C));
        }
        return retire(old,t.retired.p);
    }
    // Preserve native order across the base FILE and every extension.
    // Replace each logical DATA once, even when the old mapping occupies
    // multiple VCN segments. The credential stays bound to the base FILE.
    int edit_efs(u32 id,const Change&ch,bool convert,bool encrypt,Attr old={},const char*name="",bool remove=false){
        auto record=rec(id);auto si=attr(record,standard);
        if(id<27||!si||si.remote()||si.size()<36||r16(record+22)&2||r64(record+32))return unsupported;
        const u32 flags=r32(si.value()+32),links=r16(record+18);
        if(flags&0xe01||!links||links>1024)return denied;
        if(bool(flags&encrypted)!=(convert?!encrypt:true)||(!convert&&!encrypt))return invalid;
        if(convert&&encrypt&&logical_attr(id,utility,"$EFS"))return corrupt;
        if(remove&&(!old||!*name))return invalid;
        TRY(prepare_writer());
        StreamKey key{};if(*name)TRY(stream_key(name,key));
        u32 count_attrs=0,changed=0;bool found=false,main=false;
        TRY(physical_visit(id,[&](Attr a){
            ++count_attrs;
            if(a.type()==utility&&(!a.named("$EFS")||(convert&&encrypt)))return unsupported;
            if(a.type()!=stream||low(a))return ok;
            if(r16(a.p+12)!=(flags&encrypted))return unsupported;
            if(!a.p[9])main=true;
            if(old.p==a.p)found=true;
            if(convert||old.p==a.p)++changed;
            return ok;
        }));
        if(!main||(old&&!found)||(!convert&&!old&&!*name))return corrupt;
        EfsCipher cipher;LegacyEfs historic;bool legacy=false;Buffer envelope;
        TRY(efs_key(id,convert&&encrypt,cipher,&envelope,0,&historic,&legacy));
        // Fresh encryption always requires a new AES credential. A
        // legacy update keeps the original descriptor and wrapping.
        if(legacy&&encrypt&&(convert||!historic.write_data))return denied;
        const u64 old_offset=old?u64(old.p-records.p):0;
        for(;;){
            if(cancelled(h))return busy;
            if(old_offset)old.p=records.p+old_offset;
            EditSet t;TRY(t.prepare(*this,2*count_attrs+2*links+10));
            Buffer store,staged;TRY(store.alloc(h,(count_attrs+2)*sizeof(Attr)));
            TRY(staged.alloc(h,u64(changed+2)*g.R,false));
            auto items=(Attr*)store.p;u32 n=0,prepared=0;
            Attr unnamed;
            auto data=[&](Attr previous,const char*stream_name,u64 size){
                if(prepared>=changed+2)return corrupt;
                Builder b(staged.p+u64(prepared++)*g.R,g.R,0,1);
                TRY(efs_payload(t,b,previous,stream_name,size,ch,cipher,encrypt,legacy?&historic:nullptr));
                Attr made{b.r+r16(b.r+20)};items[n++]=made;
                if(!made.p[9])unnamed=made;
                return ok;
            };
            bool add=!convert&&!old,header=convert&&encrypt;
            auto insert=[&](){
                add=false;return data({},name,ch.offset+ch.count);
            };
            auto envelope_attr=[&](){
                header=false;
                if(prepared>=changed+2)return corrupt;
                Builder b(staged.p+u64(prepared++)*g.R,g.R,0,1);
                TRY(stage_bytes(t,b,utility,"$EFS",envelope.p,envelope.size));
                items[n++]={b.r+r16(b.r+20)};return ok;
            };
            TRY(physical_visit(id,[&](Attr a){
                if(add&&(a.type()>stream||(a.type()==stream&&a.p[9]&&compare_stream(a,key)>0)))TRY(insert());
                if(header&&a.type()>utility)TRY(envelope_attr());
                if(convert&&!encrypt&&a.type()==utility)return low(a)?ok:retire(a,t.retired.p);
                if(a.type()!=stream||(!convert&&(!old||!same_key(a,old)))){
                    items[n++]=a;
                    if(a.type()==stream&&!a.p[9]&&!low(a))unnamed=a;
                    return ok;
                }
                if(low(a))return ok;
                if(remove)return retire(a,t.retired.p);
                char original[768]{};
                if(a.p[9])TRY(decode(a.p+r16(a.p+10),a.p[9],original,sizeof original));
                const u64 size=convert?a.size():ch.op==Edit::shrink?ch.offset:max(a.size(),ch.offset+ch.count);
                return data(a,original,size);
            }));
            if(add)TRY(insert());
            if(header)TRY(envelope_attr());
            if(!unnamed)return corrupt;
            bool grow=false;int rc=repack_file(t,id,items,n,links,grow);
            if(grow){TRY(grow_mft());continue;}
            if(rc)return rc;
            auto info=attr(t.record(0),standard).value();const auto time=stamp(h);
            w32(info+32,encrypt?flags|encrypted:flags&~encrypted);w64(info+16,time);if(!convert)w64(info+8,time);
            const auto files=t.n;
            for(u32 j=0;j<files;j++)if(bit(t.mft_bits.p,t.id(j))){
                TRY(visit(t.record(j),g.R,[&](Attr a){
                    if(a.type()!=filename)return ok;
                    if(!valid_name(a))return corrupt;
                    auto fn=a.value();w32(fn+56,(r32(fn+56)&~encrypted)|(encrypt?encrypted:0));
                    w64(fn+24,time);if(!convert)w64(fn+16,time);
                    w64(fn+40,unnamed.remote()?r64(unnamed.p+40):0);w64(fn+48,unnamed.size());return ok;
                }));
            }
            parent_needs_slots=false;
            for(u32 j=0;j<files&&!rc;j++)if(bit(t.mft_bits.p,t.id(j)))
                rc=refresh_names(t,id,t.record(j));
            if(rc==full&&parent_needs_slots){TRY(grow_mft());continue;}
            if(rc)return rc;
            TRY(commit(t,convert&&encrypt));return rebind();
        }
    }
