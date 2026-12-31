    // SPDX-License-Identifier: GPL-3.0-or-later
    // Microsoft MS-FSCC 5.2 calls PROPERTY_SET obsolete. Treat the
    // original $AttrDef types as opaque on 1.x, never as 3.x object IDs
    // or reparse buffers. No new definitions or values are invented.
    static u32 historical_type(const char*key){
        if(equal(key,"system.ntfs_volume_version"))return 0x40;
        if(equal(key,"system.ntfs_symbolic_link"))return 0xc0;
        return equal(key,"system.ntfs_property_set")?0xf0:0;
    }
    int historical_value(u32 slot,u32 type,Attr&value)const{
        if(!nt4)return unsupported;
        TRY(logical_visit(slot,[&](Attr a){
            if(a.type()!=type||a.p[9]||low(a))return ok;
            if(value)return corrupt;
            value=a;return ok;
        }));
        if(!value)return missing;
        if(r16(value.p+12)||value.initial()!=value.size()||value.size()>UINT32_MAX)return unsupported;
        if(type==0x40&&value.size()!=8)return corrupt;
        return ok;
    }
    int read_historical(u32 slot,u32 type,void*out,u32 cap,u32*size)const{
        Attr a;TRY(historical_value(slot,type,a));*size=a.size();
        if(cap<*size)return full;
        return *size?transfer(a,0,out,*size):ok;
    }
    // Replace an existing user value in a staged FILE, retaining the
    // resident/non-resident storage form. The volume's revision belongs
    // to the formatter and is never changed through a metadata property.
    int replace_historical(u32 slot,u32 type,const void*data,u32 bytes){
        if(!nt4||type==0x40)return unsupported;
        if(!user_record(slot))return denied;
        TRY(prepare_writer());
        Attr a;TRY(historical_value(slot,type,a));
        if(listed(slot)||owner(a)!=slot||r64(rec(slot)+32))return unsupported;
        auto p=rec(slot);auto si=attr(p,standard);
        if(!si||si.remote()||si.size()!=48)return corrupt;
        if(r32(si.value()+32)&1)return denied;
        EditSet t;TRY(t.prepare(*this));TRY(t.add(*this,slot));
        auto b=build_record(t.record(0),slot,r16(p+16),r16(p+22),r16(p+18));
        TRY(visit(p,g.R,[&](Attr old){
            if(old.p!=a.p)return b.copy(old);
            TRY(retire(old,t.retired.p));
            if(!bytes)return ok;
            if(old.remote())return stage_bytes(t,b,type,"",(const u8*)data,bytes);
            TRY(b.local(type,data,bytes));
            attr(b.r,type).p[22]=old.p[22];return ok;
        }));
        w64(attr(b.r,standard).value()+16,stamp(h));
        return commit(t);
    }
