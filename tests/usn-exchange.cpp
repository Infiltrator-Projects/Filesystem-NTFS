// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
// Exercise both format origins. Windows verifies provider records with
// FSCTL_READ_USN_JOURNAL via fsutil, and this reader finds its native writes.
int main(int argc,char**argv){
    REQUIRE(argc==4||argc==5);Driver d(argv[1],"ntfs");auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Disk disk(512,128ull<<20);auto h=disk.host();
    const bool create=!std::strcmp(argv[2],"create");
    if(create){REQUIRE(argc==4);OK(d.v->format(&h,1,"CHANGES",0));}
    else{
        REQUIRE(argc==5&&!std::strcmp(argv[2],"returned"));
        auto f=std::fopen(argv[3],"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size());
        REQUIRE(std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }
    // A host-supplied creator descriptor with SYSTEM as owner and
    // BUILTIN/Users as primary group. Verify both SIDs in Windows.
    const u8 options[]={
        's','h','a','r','e','d','e','l','e','t','e',',',
        'r','e','n','a','m','e','_','r','e','p','l','a','c','e',',',
        'c','r','e','a','t','o','r','=',
        1,0,4,128, 20,0,0,0, 32,0,0,0, 0,0,0,0, 48,0,0,0,
        1,1,0,0,0,0,0,5,18,0,0,0,
        1,2,0,0,0,0,0,5,32,0,0,0,33,2,0,0,
        2,0,52,0,2,0,0,0,
        0,0,20,0,255,1,31,0,1,1,0,0,0,0,0,5,18,0,0,0,
        0,0,24,0,255,1,31,0,1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0
    };
    if(!create){h.options_format_id="ntfs";h.options_data=options;h.options_bytes=sizeof options;}
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;OK(c->mount(&h,&v,&info));
    auto key="system.ntfs_usn_journal";
    u64 header[7]{},limits[]={8u<<20,1u<<20};u32 used=0;
    if(create){
        OK(m->set_xattr(v,"/",key,limits,16,0));
        OK(c->create(v,"/from-provider.txt",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/from-provider.txt",0,"provider",8));
    }
    OK(m->get_xattr(v,"/",key,header,sizeof header,&used));REQUIRE(used==56&&header[0]);
    // Independently read Windows V2 records and match the four-event
    // replacement group on both native and provider media. Ignore other
    // file events but require the exact references and names in order.
    struct Events {
        u32 step=0;u64 source=0,target=0;
        void see(const u8*p,u32 n,const char*from,const char*to,bool linked){
            if(n<60||p[4]!=2)return;
            const u32 off=p[58]+256*p[59],len=p[56]+256*p[57];
            REQUIRE(off+len<=n);
            auto match=[&](const char*name){
                if(len!=std::strlen(name)*2)return false;
                for(u32 j=0;j<len;j+=2)if(p[off+j]!=name[j/2]||p[off+j+1])return false;
                return true;
            };
            const bool old=match(from),dest=match(to);
            if(!old&&!dest)return;
            u32 reason=0;u64 ref=0;
            std::memcpy(&reason,p+40,4);std::memcpy(&ref,p+8,8);
            const u32 expected[]={linked?0x80010000u:0x80000200u,0x1000,0x2000,0x80002000};
            if(!step&&reason!=expected[0])return;
            REQUIRE(step<4&&reason==expected[step]&&(step==1?old:dest));
            if(step==0)target=ref;
            else if(step==1){source=ref;REQUIRE(source!=target);}
            else REQUIRE(ref==source);
            ++step;
        }
    };
    Events last,linked;
    u64 cursor=header[1];bool seen=false;
    const char*want=create?"from-provider.txt":"from-windows.txt";
    while(cursor<header[2]){
        char q[72];std::snprintf(q,sizeof q,"system.ntfs_usn_records.%llu",(unsigned long long)cursor);
        u8 records[8192];OK(m->get_xattr(v,"/",q,records,sizeof records,&used));
        u64 next;std::memcpy(&next,records,8);REQUIRE(next>cursor&&next<=header[2]);cursor=next;
        for(u32 j=8;j<used;){
            auto p=records+j;u32 bytes=0;std::memcpy(&bytes,p,4);
            REQUIRE(bytes>=60&&bytes<=used-j);
            last.see(p,bytes,"source-last","target-last",false);
            linked.see(p,bytes,"source-linked","target-linked",true);
            auto len=p[56]+256*p[57],off=p[58]+256*p[59];
            if(p[4]==2&&u32(len)==std::strlen(want)*2&&u32(off+len)<=bytes){
                bool same=true;
                for(int i=0;i<len;i+=2)if(p[off+i]!=want[i/2]||p[off+i+1])same=false;
                if(same)seen=true;
            }
            j+=bytes;
        }
    }
    REQUIRE(seen);
    if(!create){
        REQUIRE(last.step==4&&linked.step==4);
        const auto serial=header[0];
        for(bool keep:{false,true}){
            const char*from=keep?"/aa-linked":"/aa-last";
            const char*to=keep?"/bb-linked":"/bb-last";
            OK(c->create(v,from,IFS_FS_ENTRY_FILE));OK(c->write(v,from,0,"A",1));
            OK(c->create(v,to,IFS_FS_ENTRY_FILE));OK(c->write(v,to,0,"B",1));
            if(keep)OK(m->hardlink(v,to,"/left"));
            OK(m->get_xattr(v,"/",key,header,sizeof header,&used));
            char query[72];std::snprintf(query,sizeof query,"system.ntfs_usn_records.%llu",
                                        (unsigned long long)header[2]);
            OK(c->rename(v,from,to));
            u8 data[4096];OK(m->get_xattr(v,"/",query,data,sizeof data,&used));
            Events result;
            for(u32 j=8;j<used;){
                REQUIRE(used-j>=60);u32 n;std::memcpy(&n,data+j,4);
                REQUIRE(n>=60&&n<=used-j);result.see(data+j,n,from+1,to+1,keep);j+=n;
            }
            REQUIRE(result.step==4);
        }
        OK(c->create(v,"/journal-edited.txt",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/journal-edited.txt",0,"return",6));
        OK(c->unmount(v));OK(c->mount(&h,&v,&info));
        OK(m->get_xattr(v,"/",key,header,sizeof header,&used));
        REQUIRE(header[0]==serial&&header[2]>cursor);
    }
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    {
        auto f=std::fopen(argv[argc-1],"wbx");REQUIRE(f);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    }
    std::printf("USN exchange %s PASS\n",argv[3]);
}
