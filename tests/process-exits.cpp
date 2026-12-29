// SPDX-License-Identifier: GPL-3.0-or-later
// Test the on-media state after a child exits at each successful defrag
// flush. Use an unlinked regular file and an independently opened V2 lease.
#include "host.hpp"
#include <unistd.h>
#include <sys/wait.h>
#include <algorithm>
struct Image : Disk {
    FILE* backing=std::tmpfile();
    int fd=backing?fileno(backing):-1;
    unsigned stop=0;
    explicit Image(u32 sector):Disk(sector){REQUIRE(fd>=0);}
    ~Image(){std::fclose(backing);}
    Host child(){
        Host h=host();
        h.read_at=[](void*ctx,u64 off,void*p,u32 n){
            auto&d=*static_cast<Image*>(static_cast<Disk*>(ctx));REQUIRE(d.valid(off,n));
            return pread(d.fd,p,n,off)==ssize_t(n)?0:-1;
        };
        h.write_at=[](void*ctx,u64 off,const void*p,u32 n){
            auto&d=*static_cast<Image*>(static_cast<Disk*>(ctx));REQUIRE(d.valid(off,n));
            return pwrite(d.fd,p,n,off)==ssize_t(n)?0:-1;
        };
        h.flush=[](void*ctx){
            auto&d=*static_cast<Image*>(static_cast<Disk*>(ctx));
            if(fdatasync(d.fd))return -1;
            if(++d.io.flushes==d.stop)_exit(77);
            return 0;
        };
        return h;
    }
};
static void run(Driver&drv,u32 s){
    Image d(s);REQUIRE(d.backing);
    auto c=drv.c;auto f=drv.df;auto h=d.host();
    void*vol=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(drv.v->format(&h,1,"Exit",0));OK(c->mount(&h,&vol,&info));
    const char* a="/MOVE.BIN";const char*b="/GUARD.BIN";
    OK(c->create(vol,a,IFS_FS_ENTRY_FILE));OK(c->create(vol,b,IFS_FS_ENTRY_FILE));
    u8 buf[65536],actual[65536];
    for(int j=0;j<4;++j)for(auto name:{a,b}){
        std::memset(buf,(a==name?32:64)+j,sizeof buf);
        OK(c->write(vol,name,j*sizeof buf,buf,sizeof buf));
    }
    IfsFsExtentV2 ext[32]{};u32 count=0;
    OK(f->map(vol,a,0,ext,32,&count));REQUIRE(count>1);
    OK(c->unmount(vol));REQUIRE(!d.allocated);
    const auto seed=d.image;
    for(unsigned policy:{0u,10u})for(unsigned n=1;n<=5;n++){
        REQUIRE(pwrite(d.fd,seed.data(),seed.size(),0)==ssize_t(seed.size())&&!fdatasync(d.fd));
        d.stop=n;d.io={};
        auto child=fork();REQUIRE(child>=0);
        if(!child){
            auto hw=d.child();OK(c->mount(&hw,&vol,&info));
            void*plan=nullptr;OK(f->plan(vol,a,policy,&plan));u64 moved=0;
            OK(f->execute(vol,plan,&moved));_exit(78);
        }
        int status=0;REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==77);
        REQUIRE(pread(d.fd,d.image.data(),seed.size(),0)==ssize_t(seed.size()));
        auto ro=d.host(true);
        auto check_files=[&]{
            for(int j=0;j<4;++j)for(auto name:{a,b}){
                std::memset(buf,(a==name?32:64)+j,sizeof buf);
                OK(c->read(vol,name,j*sizeof buf,actual,sizeof actual));
                REQUIRE(!std::memcmp(buf,actual,sizeof buf));
            }
        };
        if(n>=2&&n<=4)REQUIRE(c->mount(&ro,&vol,&info)!=0&&!vol);
        if(n==4){
            // Both allocations have already been reconciled. A dirty
            // flag alone cannot identify a safe provider-specific repair.
            REQUIRE(c->mount(&h,&vol,&info)!=0&&!vol&&!d.io.writes&&!d.allocated);
            std::printf("NTFS %u policy %u flush %u dirty alone refused without writes PASS\n",s,policy,n);
            continue;
        }
        if(n==2||n==3){
            OK(c->mount(&h,&vol,&info));u64 repaired=0;
            REQUIRE(c->read(vol,a,0,buf,1)==IFS_FS_BUSY);
            OK(f->recover(vol,0,&repaired));REQUIRE(repaired==64);
            check_files();OK(c->unmount(vol));
        }
        OK(c->mount(&ro,&vol,&info));check_files();
        u64 errors=1;OK(drv.v->check(vol,0,&errors));REQUIRE(!errors);
        OK(c->unmount(vol));REQUIRE(!d.allocated);
        std::printf("NTFS %u policy %u flush %u %s and both files compared PASS\n",s,policy,n,(n==2||n==3)?"recovered":"clean");
    }
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver drv(argv[1],"ntfs");
    run(drv,512);run(drv,4096);
}
