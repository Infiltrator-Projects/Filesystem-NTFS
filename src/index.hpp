    struct Key {
        u64 ref;
        u8 data[576];
        u32 bytes()const{return 66+2*data[64];}
        u32 slot()const{return align(16+bytes(),8);}
        void emit(u8*dst)const{
            w64(dst,ref);w16(dst+8,slot());w16(dst+10,bytes());
            memcpy(dst+16,data,bytes());
        }
    };
    struct Keys {
        Buffer buf;
        u32 used=0;
        Key*data(){return (Key*)buf.p;}
    };
    int insert(Keys&keys,u64 ref,const u8*fn){
        if(!fn[64])return corrupt;
        if(keys.used>=keys.buf.size/sizeof(Key)){
            // The number of links in a directory can exceed the number
            // of FILE records. Grow independently of the MFT capacity.
            if(keys.used>=4096)return full;
            Buffer next;TRY(next.alloc(h,min(4096,2*(keys.used+1))*sizeof(Key),false));
            if(keys.used)memcpy(next.p,keys.buf.p,keys.used*sizeof(Key));
            keys.buf.reset();keys.buf.owner=&h;keys.buf.p=next.p;keys.buf.size=next.size;
            next.p=nullptr;
        }
        auto p=keys.data();u32 i=keys.used;
        while(i){
            auto prev=p[i-1].data;
            int c=compare(prev+66,prev[64],fn+66,fn[64]);
            if(c==0)return exists;
            if(c<0)break;
            p[i]=p[i-1];--i;
        }
        p[i].ref=ref;memcpy(p[i].data,fn,66+fn[64]*2);++keys.used;
        return ok;
    }
    static void key_header(u8*p,u32 start,u32 n,u32 capacity,bool branches){
        w32(p,start);w32(p+4,n);w32(p+8,capacity);p[12]=branches;
    }
    void root_header(u8*p,u32 bytes,bool branches)const{
        w32(p,filename);w32(p+4,1);w32(p+8,4096);
        p[12]=4096/(g.C<=4096?g.C:512);
        key_header(p+16,16,bytes-16,bytes-16,branches);
    }
    static void terminator(u8*p,bool child,u64 vcn=0){
        w16(p+8,child?24:16);w16(p+12,child?3:2);if(child)w64(p+16,vcn);
    }
    // The returned INDX blocks are staged before any parent record changes.
    // Separator entries occur exactly once, either in the root or a branch.
    int index(Builder&b,Keys&keys,Buffer&pages,u32&blocks,bool external){
        blocks=0;
        auto k=keys.data();
        u32 n=48;
        for(u32 j=0;j<keys.used;j++)n+=k[j].slot();
        u8 root[4096]{};
        if(!external&&n<=sizeof(root)&&r32(b.r+24)+n+32<=g.R){
            root_header(root,n,false);u32 off=32;
            for(u32 j=0;j<keys.used;j++){k[j].emit(root+off);off+=k[j].slot();}
            terminator(root+off,false);return b.local(rootkey,root,n,"$I30");
        }
        u32 separators[64]{},from[64]{},cursor=0;
        do{
            if(blocks>=63)return full;
            from[blocks]=cursor;
            u32 at=64;
            while(cursor<keys.used&&at+k[cursor].slot()+16<=4096)at+=k[cursor++].slot();
            separators[blocks++]=cursor;
            if(cursor==keys.used)break;
            if(cursor+1==keys.used)--separators[blocks-1];else ++cursor;
        }while(cursor<keys.used);
        if(separators[blocks-1]!=keys.used){
            // Leave an actual entry for the final leaf.
            from[blocks]=keys.used-1;separators[blocks++]=keys.used;
        }
        const u32 leaves=blocks;
        // When a cluster exceeds the index page, child VCNs use 512-byte
        // units. Allocation still owns whole clusters, including tail slack.
        const u64 scale=4096/(g.C<=4096?g.C:512);
        TRY(pages.alloc(h,align((leaves+(leaves>1))*4096,g.C)));
        auto page=[&](u32 i){
            u8*p=pages.p+4096*i;
            memcpy(p,"INDX",4);w16(p+4,40);w16(p+6,9);w64(p+16,i*scale);
            return p;
        };
        for(u32 j=0;j<leaves;j++){
            u8*p=page(j);u32 at=64;
            for(u32 v=from[j];v<separators[j];v++){k[v].emit(p+at);at+=k[v].slot();}
            terminator(p+at,false);key_header(p+24,40,at+16-24,4096-24,false);
            protect(p);
        }
        if(leaves>1){
            u8*p=page(leaves);u32 at=64;
            for(u32 j=0;j+1<leaves;j++){
                auto&key=k[separators[j]];const u32 bytes=key.slot()+8;
                if(at+bytes+24>4096)return full;
                key.emit(p+at);w16(p+at+8,bytes);w16(p+at+12,1);
                w64(p+at+bytes-8,j*scale);at+=bytes;
            }
            terminator(p+at,true,(leaves-1)*scale);
            key_header(p+24,40,at,4096-24,true);protect(p);++blocks;
        }
        root_header(root,56,true);terminator(root+32,true,(blocks-1)*scale);
        return b.local(rootkey,root,56,"$I30");
    }
    int index_extents(Builder&b,u64 at,u32 blocks){
        if(!blocks)return ok;
        TRY(b.extent(indexdata,blocks*4096,g.C,at,"$I30"));
        u8 map[8]{};for(u32 i=0;i<blocks;i++)mark(map,i,true);
        return b.local(bits,map,8,"$I30");
    }
