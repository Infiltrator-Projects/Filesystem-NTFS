// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "base.hpp"
#include "native_tables.hpp"
namespace fs {
// Every FILE and INDX record uses 512-byte update sequence strides,
// independently of the transfer size negotiated with the device.
inline int restore(u8*r,u32 n,const char*signature){
    if(n<512||n%512||!same(r,signature,4))return corrupt;
    const u32 off=r16(r+4),slots=r16(r+6);
    if(off<8||off%2||slots!=n/512+1||off+slots*2>510)return corrupt;
    for(u32 i=1;i<slots;i++){
        if(r16(r+512*i-2)!=r16(r+off))return corrupt;
        w16(r+512*i-2,r16(r+off+i*2));
    }
    return ok;
}
// Pre-XP FILE records have no on-disk record number. In a decoded
// record the first two saved sector tails are redundant, so those four
// bytes can carry the actual slot for reference() until protect() copies
// the sector tails back. No byte of the shorter disk header is extended.
inline int decode_file(u8*r,u32 bytes,u32 slot){
    if(r16(r+4)<42)return corrupt;
    TRY(restore(r,bytes,"FILE"));
    if(r16(r+4)==42&&bytes>=1024)w32(r+44,slot);
    return ok;
}
inline void protect(u8*r){
    const u32 off=r16(r+4),slots=r16(r+6);
    u16 seq=r16(r+off)+1;if(!seq||seq==0xffff)seq=1;
    w16(r+off,seq);
    for(u32 i=1;i<slots;i++){
        w16(r+off+i*2,r16(r+512*i-2));w16(r+512*i-2,seq);
    }
}
// NUL-terminated names and length-delimited LX targets share the same
// scalar rules. The latter have no accessible sentinel after the last byte.
inline int utf8_scalar(const u8*&p,const u8*end,u32&c){
    if(p==end||!*p)return invalid;
    c=*p++;
    if(c>=128){
        if(c<194||c>244)return invalid;
        const unsigned n=c<224?1:c<240?2:3;
        c&=127u>>(n+1);
        for(unsigned i=0;i<n;i++){
            if(p==end||(*p&192)!=128)return invalid;
            c=(c<<6)|(*p++&63);
        }
        if((n==2&&c<2048)||(n==3&&c<65536)||c>0x10ffff||(c>=0xd800&&c<0xe000))return invalid;
    }
    return ok;
}
inline int encode(const char*src,u8*dst,u32 cap,u32&units){
    const u8*p=(const u8*)src;units=0;
    while(*p){
        u32 c;TRY(utf8_scalar(p,nullptr,c));
        if(c>=65536){
            if(units==cap)return invalid;
            c-=65536;w16(dst+2*units++,0xd800+(c>>10));c=0xdc00+(c&1023);
        }
        if(units==cap)return invalid;
        w16(dst+2*units++,c);
    }
    return ok;
}
inline int decode(const u8*p,u32 units,char*dst,u32 cap){
    u32 n=0;
    for(u32 i=0;i<units;i++){
        u32 c=r16(p+i*2);
        if(!c)return corrupt;
        if(c>=0xd800&&c<0xe000){
            if(c>=0xdc00||++i>=units)return corrupt;
            const u32 low=r16(p+i*2);
            if(low<0xdc00||low>=0xe000)return corrupt;
            c=0x10000+((c-0xd800)<<10)+(low-0xdc00);
        }
        const u32 count=c<128?1:c<2048?2:c<65536?3:4;
        if(n+count>=cap)return full;
        for(u32 j=count-1;j;j--){dst[n+j]=char(128|(c&63));c>>=6;}
        dst[n]=char(c|(count==1?0:count==2?192:count==3?224:240));n+=count;
    }
    dst[n]=0;return ok;
}
enum Kind:u32 { standard=0x10,attrlist=0x20,filename=0x30,security=0x50,
        volname=0x60,volinfo=0x70,stream=0x80,rootkey=0x90,indexdata=0xa0,bits=0xb0,reparse=0xc0,
        ea_info=0xd0,ea_data=0xe0 };
struct Attr {
    u8*p=nullptr;
    explicit operator bool()const{return p!=nullptr;}
    u32 type()const{return r32(p);}
    bool remote()const{return p[8]!=0;}
    bool sparse()const{return r16(p+12)==0x8000;}
    bool mapped()const{return sparse()||r16(p+12)==1;}
    u64 size()const{return remote()?r64(p+48):r32(p+16);}
    u64 initial()const{return remote()?r64(p+56):size();}
    u8*value()const{return p+r16(p+20);}
    bool named(const char*s)const{
        const u32 n=p[9];
        if(n!=len(s))return false;
        for(u32 i=0;i<n;i++)if(r16(p+r16(p+10)+2*i)!=u8(s[i]))return false;
        return true;
    }
    // A sparse DATA hole consumes a virtual range only. Bound the
    // logical run list separately from each allocated physical run.
    u64 vcn_limit(u64 clusters)const{
        return type()==stream&&sparse()?max(clusters,UINT32_MAX):clusters;
    }
    template<class Visit>int runs(u64 clusters,bool old_pairs,Visit visit)const{
        if(!remote())return unsupported;
        u32 at=r16(p+32),limit=r32(p+4);
        u64 vcn=r64(p+16),lcn=0;
        const auto ceiling=vcn_limit(clusters);
        if(vcn>=ceiling)return corrupt;
        while(at<limit&&p[at]){
            u32 head=p[at++],width=head&15,delta=head>>4;
            if(!width||width>8||delta>8||width+delta>limit-at)return corrupt;
            u64 n=get(p+at,width);at+=width;
            if(!n||n>ceiling-vcn)return corrupt;
            // NTFS 1.x encodes a hole as a delta to the signed LCN
            // -1. The following delta is relative to that sentinel. A
            // modern zero-width delta leaves the previous LCN unchanged.
            bool hole=!delta;
            if(delta){
                u64 step=get(p+at,delta);
                if(delta<8&&(p[at+delta-1]&128))step|=UINT64_MAX<<(8*delta);
                at+=delta;
                if(lcn==UINT64_MAX){
                    if(!old_pairs||step>>63)return corrupt;
                    lcn=step-1;
                }else if(step>>63){
                    if(0-step>lcn+u64(old_pairs))return corrupt;
                    lcn+=step;
                }else{
                    if(step>=clusters-lcn)return corrupt;
                    lcn+=step;
                }
                hole=lcn==UINT64_MAX;
                if(hole&&(!old_pairs||type()!=stream||(!mapped()&&!named("$Bad"))))return corrupt;
                if(!hole&&(lcn>=clusters||n>clusters-lcn))return corrupt;
            }
            TRY(visit(vcn,hole?0:lcn,n,hole));
            vcn+=n;
        }
        if(at==limit||vcn!=r64(p+24)+1)return corrupt;
        return ok;
    }
};
// Name offsets, payload offsets and mapping-pair boundaries are validated
// before any consumer may walk the attributes of a decoded record.
template<class F>int visit(u8*r,u32 size,F fn){
    const u32 used=r32(r+24);u32 at=r16(r+20);
    if(used>size||r32(r+28)!=size||at<42||at%8||at>used||r16(r+4)+2u*r16(r+6)>at)return corrupt;
    while(used-at>=4){
        auto p=r+at;
        if(r32(p)==UINT32_MAX)return ok;
        if(used-at<24)return corrupt;
        const u32 n=r32(p+4),prefix=p[8]?64:24;
        if(n<prefix||n%8||n>used-at||p[8]>1)return corrupt;
        if(p[9]&&(r16(p+10)<prefix||r16(p+10)+2u*p[9]>n))return corrupt;
        if(p[9]&&r16(p+10)+2u*p[9]>r16(p+(p[8]?32:20)))return corrupt;
        if(p[8]){
            if(r16(p+32)<64||r16(p+32)>=n||r64(p+56)>r64(p+48))return corrupt;
        }else if(r16(p+20)<24||r16(p+20)>n||r32(p+16)>n-r16(p+20))return corrupt;
        TRY(fn(Attr{p}));at+=n;
    }
    return corrupt;
}
inline Attr attr(u8*r,u32 kind,const char*name=""){
    if(!r)return {};
    u8*p=r+r16(r+20);
    while(r32(p)!=UINT32_MAX){
        Attr a{p};
        if(a.type()==kind&&a.named(name))return a;
        p+=r32(p+4);
    }
    return {};
}
struct Run {u64 at,count;};
struct Builder {
    u8*r;u32 cap,next=0;bool old_pairs=false;
    Builder(u8*p,u32 n,u32 index,u16 seq,u16 flags=1,u16 links=1,bool earlier=false,bool old=false):r(p),cap(n),old_pairs(old){
        const u16 start=earlier?42:48;
        memset(p,0,n);memcpy(p,"FILE",4);w16(p+4,start);w16(p+6,n/512+1);
        w16(p+16,seq);w16(p+18,links);w16(p+20,align(start+2*(n/512+1),8));w16(p+22,flags);
        w32(p+28,n);w32(p+44,index);finish(r16(p+20));
    }
    void finish(u32 n){
        w32(r+n,UINT32_MAX);w32(r+24,n+8);w16(r+40,next);
    }
    int copy(Attr a){
        const u32 n=r32(a.p+4),at=r32(r+24)-8;
        if(n>cap-8-at)return full;
        memcpy(r+at,a.p,n);w16(r+at+14,next++);finish(at+n);return ok;
    }
    u8*begin(u32 type,const char*name,u32 bytes,bool nonresident,bool packed=false){
        const u32 at=r32(r+24)-8,base=nonresident?(packed?72:64):24;
        u8 encoded[510];u32 ns;
        if(encode(name,encoded,255,ns))return nullptr;
        const u32 off=align(base+2*ns,8),n=align(off+bytes,8);
        if(n>cap-at-8)return nullptr;
        auto p=r+at;w32(p,type);w32(p+4,n);p[8]=nonresident;p[9]=ns;
        w16(p+10,base);w16(p+14,next++);
        if(ns)memcpy(p+base,encoded,2*ns);
        finish(at+n);return p;
    }
    int local(u32 t,const void*data,u32 n,const char*name=""){
        if(n>cap)return full;
        auto p=begin(t,name,n,false);if(!p)return full;
        w32(p+16,n);const u32 off=align(24+2*p[9],8);w16(p+20,off);
        if(t==filename)p[22]=1;
        if(n)memcpy(p+off,data,n);
        return ok;
    }
    int remote(u32 t,u64 bytes,u32 unit,const Run*runs,u32 count,const char*name="",bool sparse=false,u16 encoding=0,u16 shift=4){
        u8 pairs[4096];u32 n=0;u64 blocks=0,prev=0,stored=0;
        for(u32 j=0;j<count;j++){
            const auto&run=runs[j];
            if(!run.count||n>sizeof(pairs)-18)return full;
            u32 w=1,k=0;
            while(w<8&&(run.count>>(8*w-1)))++w;
            const bool hole=sparse||(encoding&&!run.at);
            const u64 target=hole?UINT64_MAX:run.at;
            const u64 diff=target-prev;
            if(!hole||old_pairs){
                if(!hole)stored+=run.count;
                k=1;
                while(k<8&&int64_t(diff)>>(8*k-1)!=(int64_t(diff)<0?-1:0))++k;
                prev=target;
            }
            pairs[n++]=w|(k<<4);put(pairs+n,run.count,w);n+=w;
            put(pairs+n,diff,k);n+=k;blocks+=run.count;
        }
        pairs[n++]=0;
        auto p=begin(t,name,n,true,encoding);if(!p)return full;
        const u32 off=align((encoding?72:64)+2*p[9],8);
        if(encoding){w16(p+12,encoding);w16(p+34,shift);w64(p+64,stored*unit);}
        w64(p+24,blocks-1);w16(p+32,off);w64(p+40,blocks*unit);w64(p+48,bytes);
        w64(p+56,sparse?0:bytes);memcpy(p+off,pairs,n);return ok;
    }
    int extent(u32 t,u64 bytes,u32 unit,u64 at,const char*name="",bool sparse=false){
        Run run{at,ceildiv(bytes,unit)};
        return remote(t,bytes,unit,&run,1,name,sparse);
    }
};
inline u64 reference(const u8*r){return (u64(r16(r+16))<<48)|r32(r+44);}
inline u64 stamp(const Host&h){return now(h)/100+116444736000000000ULL;}
inline int attributes(Builder&b,u64 when,u32 flags,u32 sid){
    u8 info[72]{};for(unsigned i=0;i<4;i++)w64(info+8*i,when);
    w32(info+32,flags);w32(info+52,sid);
    return b.local(standard,info,sid?72:48);
}
inline int file_name(Builder&b,u64 parent,const char*name,u32 flags,u64 when,u64 bytes,u64 allocated,u8 kind){
    u8 fn[576]{};u32 n=0;
    TRY(encode(name,fn+66,255,n));w64(fn,parent);
    for(unsigned i=1;i<=4;i++)w64(fn+8*i,when);
    w64(fn+40,allocated);w64(fn+48,bytes);w32(fn+56,flags);fn[64]=n;fn[65]=kind;
    return b.local(filename,fn,66+n*2);
}
}
