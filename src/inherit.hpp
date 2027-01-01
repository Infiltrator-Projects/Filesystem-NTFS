// SPDX-License-Identifier: GPL-3.0-or-later
    // A trusted host may bind a creator descriptor to a volume lease.
    // Resolve CREATOR_OWNER/GROUP only for effective inherited ACEs.
    // Descendants must still see the original placeholder SIDs.
    struct Inheritance {u64 parent;u32 key;};
    Inheritance inherited[2]{};
    static u32 file_rights(u32 access){
        u32 mask=access&0xfffffff;
        if(access&0x80000000)mask|=0x120089;
        if(access&0x40000000)mask|=0x120116;
        if(access&0x20000000)mask|=0x1200a0;
        if(access&0x10000000)mask|=0x1f01ff;
        return mask;
    }
    int inherit_security(EditSet&t,u32 parent,bool folder,u32&key,Buffer&result,u32&length){
        auto&cache=inherited[folder];
        if(!nt4&&cache.parent==reference(rec(parent))){key=cache.key;return ok;}
        Buffer sd,base;u32 bytes=0;
        TRY(sd.alloc(h,65536,false));TRY(security_data(parent,sd.p,65536,&bytes));
        const u8*def=tables::acl;
        u32 defsize=sizeof(tables::acl);
        if(creation.sd){
            def=creation.sd;defsize=creation.bytes;
        }else if(!nt4){
            TRY(shared_security(257,base));def=base.p+20;defsize=base.size-20;
        }
        TRY(result.alloc(h,65536));auto out=result.p;out[0]=1;
        u32 used=20;u16 control=0x8000;
        const u8*who[2]{};
        for(u32 i=0;i<2;i++){
            const u32 pos=r32(def+4+4*i);if(!pos)continue;
            who[i]=def+pos;
            const u32 len=sid_size(who[i],defsize-pos);
            memcpy(out+used,who[i],len);w32(out+4+4*i,used);used+=len;
        }
        bool changed=false;
        for(u32 offset=12;offset<=16;offset+=4){
            u32 address=r32(sd.p+offset);
            auto source=sd.p+address;
            const u32 begin=used;
            u32 entries=0;
            if(address){
                if(used+8>65536)return full;
                out[used]=source[0];used+=8;
                auto ace=source+8;
                for(u32 j=0;j<r16(source+4);j++,ace+=r16(ace+2)){
                    u32 type=ace[0],flags=ace[1],len=r16(ace+2);
                    bool effective=flags&(folder?2:1);
                    const bool pass=folder&&(flags&3)&&!(flags&4);
                    if(!effective&&!pass)continue;
                    u32 pos=8,server_bytes=0,server_index=0;
                    bool server_creator=false;
                    if(type==4){
                        server_bytes=sid_size(ace+12,len-12);
                        if(!server_bytes)return corrupt;
                        if(server_bytes==12&&same(ace+14,"\0\0\0\0\0\3",6)){
                            // CREATOR_OWNER_SERVER and CREATOR_GROUP_SERVER
                            // are distinct from the client creator SIDs.
                            const auto rid=r32(ace+20);
                            if(rid!=2&&rid!=3)return unsupported;
                            server_creator=true;server_index=rid-2;
                        }
                        pos=12+server_bytes;
                    }
                    if((type>=5&&type<=8)||type==11||type==12||type==15||type==16){
                        const u32 opt=r32(ace+8);
                        // The inherited object type follows the optional
                        // object type. Match native GUID bytes only.
                        const auto cls=creation.classes[folder];
                        if((opt&2)&&(!cls||!same(ace+12+16*(opt&1),cls,16)))effective=false;
                        if(!effective&&!pass)continue;
                        pos=12+(opt&1)*16+(opt&2)*8;
                    }
                    const u8*sid=ace+pos;
                    const u32 old=sid_size(sid,len-pos);
                    const bool creator=old==12&&same(sid+2,"\0\0\0\0\0\3",6)&&r32(sid+8)<=1;
                    const u32 mask=r32(ace+4);
                    const bool split=pass&&effective&&(creator||server_creator||(mask>>28));
                    auto append=[&](bool actual,bool propagate){
                        auto to=actual&&creator?who[r32(sid+8)]:sid;
                        if(!to)return unsupported;
                        const bool replace=actual&&server_creator;
                        const auto principal=replace?creation.server[server_index]:nullptr;
                        if(replace&&!principal)return unsupported;
                        const u32 client=replace?12+8+4*principal[1]:pos;
                        const u32 size=8+4*to[1],count=len-pos-old+client+size;
                        if(used+count>65536)return full;
                        u8*e=out+used;memcpy(e,ace,replace?12:pos);
                        if(replace)memcpy(e+12,principal,client-12);
                        e[1]=(flags&0xe0)|16|(propagate?(flags&3):0)|(actual?0:8);
                        w16(e+2,count);w32(e+4,actual?file_rights(mask):mask);
                        memcpy(e+client,to,size);memcpy(e+client+size,ace+pos+old,len-pos-old);
                        used+=count;++entries;return ok;
                    };
                    if(effective)TRY(append(true,pass&&!split));
                    if(pass&&(!effective||split))TRY(append(false,true));
                }
            }
            const u16 present=offset==12?16:4;
            if(entries){
                w32(out+offset,begin);w16(out+begin+2,used-begin);w16(out+begin+4,entries);
                control|=present|(offset==12?0x800:0x400);changed=true;
            }else{
                used=begin;
                if(!(r16(def+2)&present))continue;
                control|=present;
                u32 fallback=r32(def+offset);if(!fallback)continue;
                auto acl=def+fallback;u32 size=r16(acl+2);
                if(used+size>65536)return full;
                w32(out+offset,used);memcpy(out+used,acl,size);used+=size;
            }
        }
        if(!changed&&!nt4&&!creation.sd){key=257;return ok;}
        w16(out+2,control);
        if(!valid_descriptor(out,used))return corrupt;
        if(nt4){key=0;length=used;return ok;}
        return select_descriptor(t,out,used,key);
    }
