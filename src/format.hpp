#include "historical_case.hpp"
#include "historical_acl.hpp"
    static void modern_case(u8*out){
        for(u32 i=0;i<65536;i++)w16(out+2*i,i);
        for(auto&r:tables::upper)
            for(u32 i=r[0];i<=r[1];i++)w16(out+2*i,r[2]+i-r[0]);
    }
    static int format(const Host&host,const char*label,u32 variant,u32 allocation,bool nt351=false){
        Volume v(host);u8 name[256];u32 units=0;
        v.original_revision=variant;
        v.creation.resident_log=variant==ntfs31&&host.structure_bytes>=IFS_FS_HOST_V2_OPTIONS_BYTES&&
            host.options_bytes==11&&same(host.options_data,"logresident",11);
        v.middle_boot=variant==ntfs11||nt351;
        if(v.middle_boot)v.directory_page=2048;
        v.nt4=early(variant);v.short_files=variant!=ntfs31;
        v.first_user=v.nt4?16:27;
        TRY(encode(label,name,128,units));
        u64 serial=0;TRY(ifs_fs_host_random_bytes_v2(&host,&serial,sizeof(serial)));
        return v.initialise(name,units,serial,allocation);
    }
    // The original NT attribute catalogue has fourteen 160-byte
    // entries followed by zero padding. The later object and reparse
    // identifiers used to mean volume version and symbolic link.
    int nt4_definitions(Buffer&defs)const{
        constexpr u32 row=160;
        static_assert(sizeof(tables::attrdef)==16*row);
        TRY(defs.alloc(h,36000));
        memcpy(defs.p,tables::attrdef,14*row);
        w64(defs.p+152,48);
        auto replace=[&](u32 type,const char*name,u64 lo,u64 hi){
            auto p=defs.p+(type/16-1)*row;
            memset(p,0,128);
            for(u32 i=0;name[i];i++)w16(p+2*i,name[i]);
            w64(p+144,lo);w64(p+152,hi);
        };
        replace(0x40,"$VOLUME_VERSION",8,8);
        replace(0xc0,"$SYMBOLIC_LINK",0,UINT64_MAX);
        return ok;
    }
    int initialise(const u8*title,u32 units,u64 serial,u32 allocation){
        // Generate a data volume from native NTFS attributes. No prebuilt
        // MFT, foreign volume image, helper program or embedded ELF.
        const u32 sector=h.logical_sector_bytes;
        const u64 bytes=h.volume_bytes-(middle_boot?0:sector);
        u32 cluster=middle_boot?512:allocation?allocation:4096;
        if(!allocation&&!middle_boot)while(bytes/cluster>UINT32_MAX&&cluster<(short_files?65536u:2*MiB))cluster*=2;
        if(bytes/cluster>UINT32_MAX||bytes/cluster<32)return unsupported;
        if(creation.resident_log&&cluster!=4096)return unsupported;
        const u32 rs=max(1024,sector);const u64 n=bytes/cluster;
        const u32 boot_size=max(8192,cluster);
        // NT 3.x accounts for the backup in the last run of $Boot.
        // The mirror begins one cluster beyond that sector.
        const u64 boot_bytes=boot_size+(middle_boot?sector:0);
        const u64 backup_at=middle_boot?(n/2)*cluster:bytes;
        const u64 mft_bits=middle_boot?16:2;
        g={sector,cluster,rs,n,middle_boot?17u:4u,cluster>65536?1:n/2+u64(middle_boot),bytes};
        count=max(64,cluster/rs); // The mirror must fit in the initial MFT.
        TRY(records.alloc(h,count*rs));TRY(used.alloc(h,count/8));
        TRY(bitmap.alloc(h,align(ceildiv(n,8),8)));
        TRY(uppercase.alloc(h,131072));
        modern_case(uppercase.p);
        if(short_files)historical_case(uppercase.p);
        for(u64 i=n;i<bitmap.size*8;i++)mark(bitmap.p,i,true);
        auto own=[&](u64 lcn,u64 length){
            for(u64 i=0;i<ceildiv(length,cluster);i++)mark(bitmap.p,lcn+i,true);
        };
        own(0,boot_size);own(mft_bits,used.size);own(g.mft,records.size);
        if(middle_boot)own(n/2,sector);
        u64 here=g.mft+ceildiv(records.size,cluster);
        auto reserve=[&](u64 length){
            u64 block=here;own(here,length);here+=ceildiv(length,cluster);return block;
        };
        Buffer old_defs;
        if(nt4)TRY(nt4_definitions(old_defs));
        const u32 definition_size=nt4?old_defs.size:sizeof(tables::attrdef);
        Buffer earlier_root,earlier_system,earlier_control;
        if(short_files){
            TRY(earlier_acl(earlier_system,false,false));
            TRY(earlier_acl(earlier_control,false,true));
            if(nt4)TRY(earlier_acl(earlier_root,true,false));
        }
        const auto root_acl=nt4?earlier_root.p:tables::acl_dir;
        const auto root_size=nt4?earlier_root.size:sizeof(tables::acl_dir);
        const u64 defs=reserve(definition_size),acl=middle_boot?0:reserve(root_size);
        const u64 root=reserve(directory_page),map=reserve(bitmap.size),sds=nt4?0:reserve(262144+sizeof(tables::sds));
        const u64 upper=reserve(uppercase.size),mirror_size=max(4*rs,cluster);
        const u64 log=cluster>65536?n/2:g.mirror+ceildiv(mirror_size,cluster),log_size=2*MiB;
        if(here>n/2||log+ceildiv(log_size,cluster)>n)return full;
        own(g.mirror,mirror_size);own(log,log_size);
        const u64 when=stamp(h);
        const char*system_names[]={"$MFT","$MFTMirr","$LogFile","$Volume","$AttrDef",".",
            "$Bitmap","$Boot","$BadClus",nt4?"$Quota":"$Secure","$UpCase","$Extend"};
        const char*extensions[]={"$Quota","$ObjId","$Reparse"};
        Keys roots,extra;Buffer tree;
        TRY(roots.buf.alloc(h,12*sizeof(Key)));if(!nt4)TRY(extra.buf.alloc(h,3*sizeof(Key)));
        for(u32 i=0;i<count;i++){
            const bool named=nt4?i<=10:i<12||(i>=24&&i<27);
            const bool allocated=named||i<16;
            mark(used.p,i,allocated);
            const u16 flags=!allocated?0:i==5?3:nt4?1:i==11?3:i==9?9:i>=24?13:1;
            auto b=build_record(rec(i),i,i>0&&i<16?i:1,flags,named?1:0);
            if(!allocated)continue;
            const bool legacy=nt4||(i==3||i==4||i==5||i==7||!named);
            const u32 attrs=i>=24?0x20000026:i==9&&!nt4?0x20000006:i==5?0x26:6;
            TRY(attributes(b,when,attrs,legacy?0:(i==9||i==11||i>=24?257:256)));
            if(named){
                const char*name=i<12?system_names[i]:extensions[i-24];
                const u64 parent=i<12?0x5000000000005ULL:0xb00000000000bULL;
                const u64 size=i==0?records.size:i==1?mirror_size:i==2?log_size:i==4?definition_size:
                    i==6?bitmap.size:i==7?boot_bytes:i==10?uppercase.size:0;
                TRY(file_name(b,parent,name,(flags&2)?0x10000006:attrs,when,size,align(size,cluster),3));
            }
            if(legacy){
                if(i==5&&middle_boot)TRY(b.local(security,root_acl,root_size));
                else if(i==5)TRY(b.extent(security,root_size,cluster,acl));
                else if(short_files){
                    auto&access=i==3||i==9?earlier_control:earlier_system;
                    TRY(b.local(security,access.p,access.size));
                }
                else if(i==4)TRY(b.local(security,tables::acl_attr,sizeof(tables::acl_attr)));
                else TRY(b.local(security,tables::acl,sizeof(tables::acl)));
            }
            // The seeded system indexes use the same VCN scale as $I30.
            // When the index is smaller than a cluster the unit is 512 bytes.
            auto catalogue=[&](const auto&seed,const char*name){
                u8 value[sizeof(seed)];memcpy(value,seed,sizeof(seed));
                value[12]=index_units();
                return b.local(rootkey,value,sizeof(value),name);
            };
            switch(i){
            case 0:
                TRY(b.extent(stream,records.size,cluster,g.mft));
                TRY(b.extent(bits,used.size,cluster,mft_bits));break;
            case 1:TRY(b.extent(stream,mirror_size,cluster,g.mirror));break;
            case 2:TRY(b.extent(stream,log_size,cluster,log));break;
            case 3:{
                u8 version[12]{};version[8]=nt4?1:3;version[9]=nt4?original_revision-10:short_files?0:1;
                TRY(b.local(volname,title,units*2));TRY(b.local(volinfo,version,12));
                TRY(b.local(stream,nullptr,0));break;
            }
            case 4:TRY(b.extent(stream,definition_size,cluster,defs));break;
            case 5:break;
            case 11:
                if(nt4)TRY(b.local(stream,nullptr,0));
                break;
            case 6:TRY(b.extent(stream,bitmap.size,cluster,map));break;
            case 7:
                if(middle_boot){
                    const Run runs[]={{0,16},{n/2,1}};
                    TRY(b.remote(stream,boot_bytes,cluster,runs,2));
                }else TRY(b.extent(stream,boot_size,cluster,0));
                break;
            case 8:
                TRY(b.local(stream,nullptr,0));TRY(b.extent(stream,n*cluster,cluster,0,"$Bad",true));break;
            case 9:
                if(nt4){TRY(b.local(stream,nullptr,0));break;}
                TRY(b.extent(stream,262144+sizeof(tables::sds),cluster,sds,"$SDS"));
                TRY(catalogue(tables::hash_index,"$SDH"));
                TRY(catalogue(tables::id_index,"$SII"));break;
            case 10:
                TRY(b.extent(stream,uppercase.size,cluster,upper));
                if(!short_files)TRY(b.local(stream,tables::case_info,sizeof(tables::case_info),"$Info"));
                break;
            case 24:
                TRY(catalogue(tables::owner_index,"$O"));
                TRY(catalogue(tables::quota_index,"$Q"));break;
            case 25:TRY(catalogue(tables::object_index,"$O"));break;
            case 26:TRY(catalogue(tables::reparse_index,"$R"));break;
            default:TRY(b.local(stream,nullptr,0));break;
            }
            if(named)TRY(insert(i<12?roots:extra,reference(b.r),attr(b.r,filename).value()));
        }
        for(unsigned i=nt4?1:0;i<2;i++){
            const u32 id=i?5:11;Buffer temp;TRY(temp.alloc(h,rs,false));
            auto b=build_record(temp.p,id,id,3);
            TRY(visit(rec(id),rs,[&](Attr a){return b.copy(a);}));
            u32 blocks=0;TRY(index(b,i?roots:extra,tree,blocks,i!=0));
            if(blocks!=i)return corrupt;
            TRY(index_extents(b,root,blocks));memcpy(rec(id),temp.p,rs);
        }
        for(u32 i=0;i<count;i++)protect(rec(i));
        Buffer boot,scratch;TRY(boot.alloc(h,boot_size));TRY(scratch.alloc(h,65536));
        u8*p=boot.p;p[0]=0xeb;p[1]=0x52;p[2]=0x90;memcpy(p+3,"NTFS    ",8);
        w16(p+11,sector);p[13]=cluster/sector<=128?cluster/sector:u8(-__builtin_ctz(cluster/sector));p[21]=0xf8;p[36]=128;p[38]=128;
        w64(p+40,bytes/sector);w64(p+48,g.mft);w64(p+56,g.mirror);
        p[64]=middle_boot?2:rs==cluster?1:u8(-__builtin_ctz(rs));
        p[68]=middle_boot?4:cluster==4096?1:u8(-12);w64(p+72,serial);w16(p+510,0xaa55);
        if(cancelled(h))return busy;
        // No signature is published until the record table, both allocation
        // maps, index, mirror and log are complete and durable.
        TRY(write(0,scratch.p,sector));TRY(write(backup_at,scratch.p,sector));TRY(flush());
        TRY(write(sector,boot.p+sector,boot_size-sector));TRY(write(mft_bits*cluster,used.p,used.size));
        TRY(write(g.mft*cluster,records.p,records.size));
        // The primary has already been emitted. Reuse its scratch space
        // to emit native inactive templates in the rest of the mirror.
        for(u32 i=mirror_live_slots();i<mirror_slots();i++){
            build_record(rec(i),i,1,0,0);protect(rec(i));
        }
        TRY(write(g.mirror*cluster,records.p,mirror_size));
        TRY(write(defs*cluster,nt4?old_defs.p:tables::attrdef,definition_size));
        if(!middle_boot)TRY(write(acl*cluster,root_acl,root_size));
        TRY(write(root*cluster,tree.p,directory_page));TRY(write(map*cluster,bitmap.p,bitmap.size));
        if(!nt4){
            for(u32 k=0;k<4;k++)TRY(write(sds*cluster+k*65536,scratch.p,65536));
            TRY(write(sds*cluster,tables::sds,sizeof(tables::sds)));
            TRY(write(sds*cluster+262144,tables::sds,sizeof(tables::sds)));
        }
        TRY(write(upper*cluster,uppercase.p,uppercase.size));
        memset(scratch.p,255,scratch.size);
        for(u64 k=0;k<log_size;k+=scratch.size){
            if(cancelled(h))return busy;
            TRY(write(log*cluster+k,scratch.p,scratch.size));
        }
        if(creation.resident_log)TRY(initial_log(log*cluster,log_size,cluster));
        TRY(flush());
        TRY(write(backup_at,p,sector));TRY(flush());TRY(verify(backup_at,p,sector));
        TRY(write(0,p,sector));TRY(flush());return verify(0,p,sector);
    }
