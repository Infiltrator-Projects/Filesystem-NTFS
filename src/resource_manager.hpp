    // SPDX-License-Identifier: GPL-3.0-or-later
    // Native maintenance files are not ordinary user files. In particular,
    // $Extend/$RmMetadata's children and log containers are above the
    // first allocatable MFT slot and may have additional names.
    Buffer reserved_refs;
    int reserve_metadata(){
        if(nt4)return ok;
        // Only active directories can enter this queue. An unused
        // suffix of the MFT does not require a queue of empty slots.
        Buffer pending;TRY(pending.alloc(h,u64(loaded)*sizeof(u32),false));
        TRY(reserved_refs.alloc(h,ceildiv(readonly(h)?loaded:count,8)));
        auto queue=(u32*)pending.p;u32 tail=1;
        queue[0]=11;mark(reserved_refs.p,11,true);
        for(u32 head=0;head<tail;head++){
            if(cancelled(h))return busy;
            const auto parent=queue[head];
            TRY(entries(parent,[&](u32 child,const u8*key){
                if(child<16||child>=loaded||child==parent||r64(key)!=reference(rec(parent)))return corrupt;
                if(bit(reserved_refs.p,child))return ok;
                mark(reserved_refs.p,child,true);
                if(r16(rec(child)+22)&2){
                    if(tail>=loaded)return corrupt;
                    queue[tail++]=child;
                }
                return ok;
            }));
        }
        return ok;
    }
    bool reserved_ref(u32 slot)const{
        return slot/8<reserved_refs.size&&bit(reserved_refs.p,slot);
    }
    static constexpr char txf_key[]="system.ntfs_txf_data";
    static constexpr char manager_key[]="system.ntfs_txf_manager";
    static constexpr char repair_key[]="system.ntfs_repair_config";
    // Read native fields without assuming an active Win32 transaction
    // manager. No CLFS records or repair queue entries are changed here.
    int maintenance_info(const Node&n,const char*key,void*out,u32 cap,u32*size)const{
        if(nt4)return unsupported;
        auto result=[&](const u8*p,u32 bytes){
            *size=bytes;if(cap<bytes)return full;
            memcpy(out,p,bytes);return ok;
        };
        if(equal(key,txf_key)){
            Attr raw{};
            TRY(logical_visit(n.id,[&](Attr item){
                if(item.type()!=utility||!item.named("$TXF_DATA"))return ok;
                if(raw)return unsupported;
                raw=item;return ok;
            }));
            if(!raw)return missing;
            if(raw.remote()||r16(raw.p+12)||raw.size()!=56)return unsupported;
            return result(raw.value(),56);
        }
        if(n.id!=5)return unsupported;
        auto child=[&](u32 parent,const char*name,bool directory,u32&slot){
            TRY(lookup(parent,name,slot));
            if(!reserved_ref(slot)||bool(r16(rec(slot)+22)&2)!=directory)return corrupt;
            auto fn=logical_attr(slot,filename);
            if(!valid_name(fn)||r64(fn.value())!=reference(rec(parent)))return corrupt;
            return ok;
        };
        u32 rm;TRY(child(11,"$RmMetadata",true,rm));
        if(equal(key,repair_key)){
            u32 repair;TRY(child(rm,"$Repair",false,repair));
            const auto config=logical_attr(repair,stream,"$Config");
            if(!config)return missing;
            if(config.remote()||r16(config.p+12)||config.size()!=8||r32(config.value())!=1)
                return unsupported;
            return result(config.value(),8);
        }
        if(!equal(key,manager_key))return unsupported;
        u32 log,tops,blf,txf;
        TRY(child(rm,"$Txf",true,txf));TRY(child(rm,"$TxfLog",true,log));
        TRY(child(log,"$Tops",false,tops));TRY(child(log,"$TxfLog.blf",false,blf));
        const auto meta=logical_attr(tops,stream),pages=logical_attr(tops,stream,"$T");
        const auto base=logical_attr(blf,stream);
        if(!meta||meta.remote()||r16(meta.p+12)||meta.size()!=100||
           !base||!base.remote()||!base.size()||!pages||!pages.remote()||!pages.size())return unsupported;
        auto p=meta.value();
        if(r16(p)!=10||r16(p+2)!=100||r32(p+4)!=1)return unsupported;
        if(!r64(p+8)&&!r64(p+16))return corrupt;
        return result(p+8,16);
    }
