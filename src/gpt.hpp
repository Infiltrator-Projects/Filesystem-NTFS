// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "base.hpp"
namespace fs::gpt {
using Slot=IfsPartitionV2;
using Disk=IfsPartitionHostV2;
constexpr u32 array_bytes=IFS_PARTITION_V2_LIMIT*128;
inline u32 checksum(const u8*p,u32 n){
    u32 v=~0u;
    while(n--){
        v^=*p++;
        for(unsigned k=0;k<8;++k)v=(v>>1)^(0xedb88320u & (0u-(v&1u)));
    }
    return ~v;
}
int place(u64 bytes,u32 sector,u64 prev,const Slot&s,u64&at){
    if(!ifs_partition_workspace_v2(sector)||bytes%sector||prev%sector||
       bytes<2*MiB||!s.bytes||s.bytes%sector||!s.name[0])return invalid;
    unsigned i=0;
    for(;i<sizeof(s.name)&&s.name[i];++i)if(s.name[i]<32||s.name[i]>126)return invalid;
    if(i==sizeof(s.name))return invalid;
    const u64 stop=bytes-sector-max(sector,array_bytes);
    if(prev>stop)return full;
    const u64 pad=prev?(MiB-prev%MiB)%MiB:MiB;
    if(pad>stop-prev||s.bytes>stop-prev-pad)return full;
    at=prev+pad;
    return ok;
}
int plan(const IfsFsModuleApiV2*a,u64 size,u32 sector,u64 prev,Slot*s){
    if(!s||!ifs_fs_partition_v2(a)||!ifs_fs_api_v2_valid(a,Volume::id))return invalid;
    if(!Volume::fits(s->bytes,sector))return unsupported;
    return place(size,sector,prev,*s,s->offset);
}
void header(u8*dst,u64 self,u64 other,u64 entries,u64 last,u64 blocks,const u8*uuid,u32 crc){
    memcpy(dst,"EFI PART",8);w32(dst+8,0x10000);w32(dst+12,92);
    w64(dst+24,self);w64(dst+32,other);w64(dst+40,2+blocks);
    w64(dst+48,last-blocks-1);memcpy(dst+56,uuid,16);w64(dst+72,entries);
    w32(dst+80,IFS_PARTITION_V2_LIMIT);w32(dst+84,128);w32(dst+88,crc);
    w32(dst+16,checksum(dst,92));
}
int create(const Disk*d,const Slot*slots,u32 count){
    if(!d||d->structure_bytes<sizeof(Disk)||d->flags!=IFS_PARTITION_V2_EXCLUSIVE||
       d->reserved||!d->workspace||!d->read_at||!d->write_at||!d->flush||
       !d->random_bytes||!slots||!count||count>IFS_PARTITION_V2_LIMIT)return invalid;
    const u32 s=d->sector, need=ifs_partition_workspace_v2(s);
    if(!need||!ifs_partition_workspace_v2(d->physical_sector)||d->physical_sector<s||
       d->workspace_bytes<need)return invalid;
    u64 prev=0;
    // The list can contain mixed filesystems. Each originating provider
    // already checked the format constraints for its own slot.
    for(u32 i=0;i<count;i++){
        u64 at;TRY(place(d->capacity,s,prev,slots[i],at));
        if(at!=slots[i].offset)return invalid;
        for(u32 j=0;j<i;j++)if(equal(slots[i].name,slots[j].name))return exists;
        prev=at+slots[i].bytes;
    }
    const u32 table=max(s,array_bytes),head_n=2*s+table,tail_n=s+table;
    const u64 last=d->capacity/s-1,tail_at=d->capacity-tail_n;
    u8*head=d->workspace,*entries=head+2*s,*tail=head+head_n,*tmp=tail+tail_n;
    memset(head,0,head_n+tail_n);
    if(d->random_bytes(d->context,tmp,16*(count+1)))return io;
    for(u32 i=0;i<=count;i++){
        u8*g=tmp+16*i;g[7]=(g[7]&15)|64;g[8]=(g[8]&63)|128;
        for(u32 j=0;j<i;j++)if(same(g,tmp+16*j,16))return invalid;
    }
    head[448]=2;head[450]=0xee;memset(head+451,255,3);
    w32(head+454,1);w32(head+458,min(last,UINT32_MAX));w16(head+510,0xaa55);
    for(u32 i=0;i<count;i++){
        auto&e=slots[i];u8*p=entries+i*128;
        // Match the existing generic data GUID for the mixed-disk ABI.
        w64(p,0x477284830fc63dafULL);w64(p+8,0xe47d47d8693d798eULL);
        memcpy(p+16,tmp+16*(i+1),16);w64(p+32,e.offset/s);w64(p+40,(e.offset+e.bytes)/s-1);
        for(unsigned j=0;e.name[j];++j)w16(p+56+j*2,e.name[j]);
    }
    const u32 crc=checksum(entries,array_bytes);
    memcpy(tail,entries,table);
    header(head+s,1,last,2,last,table/s,tmp,crc);
    header(tail+table,last,1,last-table/s,last,table/s,tmp,crc);
    auto verify=[&](u64 at,const u8*p,u32 n){
        return !d->read_at(d->context,at,tmp,n)&&same(p,tmp,n);
    };
    auto publish=[&](u64 at,const u8*p,u32 n){
        return !d->write_at(d->context,at,p,n)&&!d->flush(d->context)&&verify(at,p,n);
    };
    return publish(tail_at,tail,tail_n)&&publish(0,head,head_n)&&verify(tail_at,tail,tail_n)?ok:io;
}
}
