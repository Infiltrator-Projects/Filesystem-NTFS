    // Common V2 transports a complete Windows self-relative security
    // descriptor. The caller owns policy. The driver checks structure
    // and preserves ACE order, inheritance flags and callback payloads.
    static u32 sid_size(const u8*p,u32 bytes){
        if(bytes<8||p[0]!=1||p[1]>15)return 0;
        u32 n=8+4*p[1];return n<=bytes?n:0;
    }
    static bool valid_acl(const u8*p,u32 n){
        if(n<8||r16(p+2)!=n||(p[0]<2||p[0]>4))return false;
        u32 at=8;
        for(u32 j=0;j<r16(p+4);j++){
            if(n-at<8)return false;
            auto ace=p+at;const u32 type=ace[0],len=r16(ace+2);
            if(len<8||len%4||len>n-at||type>21)return false;
            u32 sid=8;
            if((type>=5&&type<=8)||type==11||type==12||type==15||type==16){
                if(p[0]!=4||len<12||r32(ace+8)>3)return false;
                u32 flags=r32(ace+8);sid=12+16*(flags&1)+8*(flags&2);
            }
            if(type==4){
                if(p[0]<3||len<12||r16(ace+8)!=1||r16(ace+10))return false;
                sid=12;
            }
            if(sid>len)return false;
            auto used=sid_size(ace+sid,len-sid);if(!used)return false;
            if(type==4){
                sid+=used;used=sid_size(ace+sid,len-sid);if(!used)return false;
            }
            if(sid+used!=len&&(type<9||type==17||type==19||type==20))return false;
            at+=len;
        }
        return true;
    }
    static bool valid_descriptor(const u8*p,u32 bytes){
        if(!p||bytes<20||bytes>65536||bytes%4||p[0]!=1||!(r16(p+2)&0x8000))return false;
        u32 start[4]{},end[4]{};
        for(u32 j=0;j<4;j++){
            const u32 off=r32(p+4+j*4);if(!off)continue;
            if(off<20||off%4||off>bytes-8)return false;
            const auto q=p+off;
            u32 size;
            if(j<2){size=sid_size(q,bytes-off);if(!size)return false;}
            else{
                if(!(r16(p+2)&(j==2?16:4)))return false;
                size=r16(q+2);
                if(size>bytes-off||size%4||!valid_acl(q,size))return false;
            }
            for(u32 k=0;k<j;k++)if(off<end[k]&&off+size>start[k]&&
                !(j==1&&off==start[0]))return false;
            start[j]=off;end[j]=off+size;
        }
        return true;
    }
    static u32 descriptor_hash(const u8*p,u32 size){
        u32 result=0;
        for(u32 i=0;i<size;i+=4)result=((result<<3)|(result>>29))+r32(p+i);
        return result;
    }
    static constexpr u32 bank=262144;
    // SII and SDH both contain a copy of the on-disk 20-byte SDS
    // header. Verify both mirrors before accepting or reusing an ID.
    int descriptor_at(Attr sds,const u8*header,Buffer&raw)const{
        const u64 off=r64(header+8);const u32 n=r32(header+16);
        if(n<40||n>65556||off%16||(off&bank)||off%bank+n>bank||
           off>sds.size()||bank+n>sds.size()-off)return corrupt;
        Buffer mirror;TRY(raw.alloc(h,n,false));TRY(mirror.alloc(h,n,false));
        TRY(transfer(sds,off,raw.p,n));TRY(transfer(sds,off+bank,mirror.p,n));
        if(!same(raw.p,header,20)||!same(raw.p,mirror.p,n)||
           !valid_descriptor(raw.p+20,n-20)||descriptor_hash(raw.p+20,n-20)!=r32(header))return corrupt;
        return ok;
    }
    int shared_security(u32 key,Buffer&raw)const{
        Catalog list("$SII",0x10,1);TRY(read_catalog(9,list));
        Attr sds=attr(rec(9),stream,"$SDS");if(!sds)return corrupt;
        for(u32 j=0;j<list.used;j++){
            auto p=list.data()[j].bytes;
            if(r32(p+16)!=key)continue;
            if(r32(p+24)!=key)return corrupt;
            return descriptor_at(sds,p+20,raw);
        }
        return corrupt;
    }
    int security_data(u32 id,void*out,u32 cap,u32*size)const{
        Attr info=logical_attr(id,standard);
        if(!info||info.remote()||info.size()<48)return corrupt;
        const u32 key=info.size()>=72?r32(info.value()+52):0;
        Buffer raw;u32 skip=0;
        if(key){
            TRY(shared_security(key,raw));skip=20;
        }else{
            Attr a=logical_attr(id,security);if(!a)return missing;
            TRY(load(a,raw,65536));
            if(!valid_descriptor(raw.p,raw.size))return corrupt;
        }
        *size=raw.size-skip;
        if(cap<*size||!out)return full;
        memcpy(out,raw.p+skip,*size);return ok;
    }
    int select_descriptor(EditSet&t,const u8*value,u32 n,u32&key){
        Catalog list("$SII",0x10,1),hashes("$SDH",0x12,2);
        TRY(read_catalog(9,list));TRY(read_catalog(9,hashes));
        Attr sds=attr(rec(9),stream,"$SDS");
        if(!sds||!sds.remote()||sds.size()>256*MiB||sds.initial()!=sds.size())return unsupported;
        if(list.used!=hashes.used||!list.used)return corrupt;
        u32 hash=descriptor_hash(value,n);u64 next=0;Buffer raw;
        key=255;
        for(u32 j=0;j<list.used;j++){
            auto p=list.data()[j].bytes;auto header=p+20;
            const u32 id=r32(p+16),len=r32(header+16);
            const u64 off=r64(header+8);
            if(id<=key||r32(header+4)!=id||off%16||(off&bank)||len<40||
               (off%bank)+len>bank||off>sds.size()||bank+len>sds.size()-off)return corrupt;
            key=id;next=max(next,off+len);
            // A hash collision must never select another file's permissions.
            u32 l=0,r=hashes.used;
            while(l<r){
                const u32 mid=(l+r)/2;auto field=hashes.data()[mid].bytes+16;
                if(r32(field)<r32(header)||(r32(field)==r32(header)&&r32(field+4)<id))l=mid+1;
                else r=mid;
            }
            if(l==hashes.used||!same(hashes.data()[l].bytes+16,header,8)||
                !same(hashes.data()[l].bytes+24,header,20))return corrupt;
            if(r32(header)==hash&&len==n+20){
                TRY(descriptor_at(sds,header,raw));
                if(same(raw.p+20,value,n))return ok;
            }
        }
        if(key==UINT32_MAX)return full;
        ++key;next=align(next,16);
        if(tracking){
            const u32 offset=r32(value+4);if(!offset||offset>n)return unsupported;
            const u32 bytes=sid_size(value+offset,n-offset);if(!bytes)return unsupported;
            t.new_sd=key;memcpy(t.new_owner,value+offset,bytes);
        }
        if(next%bank+n+20>bank)next=align(next,2*bank);
        if(next&bank)next=align(next,2*bank);
        if(next+bank+n+20>256*MiB)return full;
        Buffer updated;TRY(updated.alloc(h,max(sds.size(),next+bank+n+20)));
        TRY(transfer(sds,0,updated.p,sds.size()));
        auto header=updated.p+next;
        w32(header,hash);w32(header+4,key);w64(header+8,next);w32(header+16,n+20);
        memcpy(header+20,value,n);memcpy(header+bank,header,n+20);
        EntryKey sid{},sdh{};auto i=sid.bytes;auto d=sdh.bytes;
        w16(i,20);w16(i+2,20);w16(i+8,40);w16(i+10,4);w32(i+16,key);memcpy(i+20,header,20);
        w16(d,24);w16(d+2,20);w16(d+8,48);w16(d+10,8);w32(d+16,hash);w32(d+20,key);
        memcpy(d+24,header,20);w32(d+44,0x00490049);
        TRY(list.change(h,sid));TRY(hashes.change(h,sdh));
        Catalog*both[]={&hashes,&list};
        return stage_catalogs(t,9,both,2,&updated);
    }
#include "inherit.hpp"
    int change_security(u32 id,const u8*value,u32 bytes){
        inherited[0]={};inherited[1]={};
        if(!valid_descriptor(value,bytes))return invalid;
        if(!user_record(id)&&id!=5)return denied;
        TRY(prepare_writer());
        auto old=rec(id);Attr info=attr(old,standard);
        if(!info||info.remote()||info.size()<48)return corrupt;
        EditSet t;TRY(t.prepare(*this,2));
        if(info.size()>=72&&!logical_attr(id,security)){
            u32 key=0;TRY(select_descriptor(t,value,bytes,key));
            if(key==r32(info.value()+52))return ok;
            TRY(t.add(*this,id));
            auto out=t.record(t.n-1);memcpy(out,old,g.R);
            auto data=attr(out,standard).value();w32(data+52,key);w64(data+16,stamp(h));
        }else{
            if(listed(id)||!attr(old,security))return unsupported;
            TRY(t.add(*this,id));
            auto b=build_record(t.record(0),id,r16(old+16),r16(old+22),r16(old+18));
            TRY(visit(old,g.R,[&](Attr a){
                if(a.type()!=security)return b.copy(a);
                TRY(retire(a,t.retired.p));
                const u32 reserve=r32(old+24)-8-(a.p-old)-r32(a.p+4);
                if(r32(b.r+24)+24+align(bytes,8)+reserve<=g.R)
                    return b.local(security,value,bytes);
                return stage_bytes(t,b,security,"",value,bytes);
            }));
            auto data=attr(b.r,standard).value();
            if(info.size()>=72)w32(data+52,0);
            w64(data+16,stamp(h));
        }
        return commit(t);
    }
