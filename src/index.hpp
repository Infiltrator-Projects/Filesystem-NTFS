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
            // No fixed item limit. Bound by file references, available
            // partition bytes and the host allocation callback.
            const u64 ceiling=min(UINT32_MAX-1,h.volume_bytes/88+1);
            if(keys.used>=ceiling)return full;
            Buffer next;TRY(next.alloc(h,min(ceiling,2ull*(keys.used+1))*sizeof(Key),false));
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
    u8 index_units()const{return directory_page/(g.C<=directory_page?g.C:512);}
    void root_header(u8*p,u32 bytes,bool branches,u32 type,u32 rule)const{
        w32(p,type);w32(p+4,rule);w32(p+8,directory_page);
        p[12]=index_units();
        key_header(p+16,16,bytes-16,bytes-16,branches);
    }
    static void terminator(u8*p,bool child,u64 vcn=0){
        w16(p+8,child?24:16);w16(p+12,child?3:2);if(child)w64(p+16,vcn);
    }
    // The returned INDX blocks are staged before any parent record changes.
    // Separator entries occur exactly once, either in the root or a branch.
    template<class Entries>int pack_index(Builder&b,Entries&keys,Buffer&pages,u32&blocks,
            bool external,const char*name,u32 type,u32 rule){
        blocks=0;
        auto k=keys.data();
        u64 n=48;
        for(u32 j=0;j<keys.used;j++)n+=k[j].slot();
        u8 root[4096]{};
        if(!external&&n<=sizeof(root)&&r32(b.r+24)+n+32<=g.R){
            root_header(root,n,false,type,rule);u32 off=32;
            for(u32 j=0;j<keys.used;j++){k[j].emit(root+off);off+=k[j].slot();}
            terminator(root+off,false);return b.local(rootkey,root,n,name);
        }
        // Pack leaves first, promoting one real key between neighbours.
        // At each higher level children are consecutive in page order.
        // A child's boundary is the key after the whole subtree. The
        // rightmost boundary is a sentinel and is never emitted.
        struct NodePage {u32 first,past,boundary;};
        Buffer storage;
        if(!power(directory_page)||directory_page<512||directory_page>65536)return unsupported;
        const u32 start=max(64,align(40+2*(directory_page/512+1),8));
        const u64 max_pages=min(UINT32_MAX-1,h.volume_bytes/directory_page);
        TRY(storage.alloc(h,min(max_pages,2*u64(keys.used)+1)*sizeof(NodePage),false));
        auto layout=(NodePage*)storage.p;
        auto append=[&](u32 first,u32 past,u32 boundary){
            if(blocks>=storage.size/sizeof(NodePage))return full;
            layout[blocks++]={first,past,boundary};return ok;
        };
        u32 cursor=0;
        do{
            const u32 first=cursor;
            u32 at=start;
            while(cursor<keys.used&&at+k[cursor].slot()+16<=directory_page)at+=k[cursor++].slot();
            if(cursor==first&&cursor<keys.used)return full;
            if(cursor+1==keys.used){
                if(cursor==first+1)return full;
                --cursor;
            }
            TRY(append(first,cursor,cursor));
            if(cursor==keys.used)break;
            ++cursor;
        }while(cursor<keys.used);
        const u32 leaves=blocks;
        u32 level=0;
        while(blocks-level>1){
            const u32 last=blocks;
            cursor=level;level=last;
            while(cursor<last){
                u32 first=cursor,at=start;
                while(cursor+1<last){
                    const u32 boundary=layout[cursor].boundary;
                    if(boundary>=keys.used)return corrupt;
                    const u32 bytes=k[boundary].slot()+8;
                    if(at+bytes+24>directory_page)break;
                    at+=bytes;++cursor;
                }
                ++cursor; // Right child of the final separator.
                if(cursor+1==last)--cursor; // Never leave a lone child.
                if(cursor-first<2)return full;
                TRY(append(first,cursor,layout[cursor-1].boundary));
            }
        }
        const u64 scale=index_units();
        TRY(pages.alloc(h,align(u64(blocks)*directory_page,g.C)));
        for(u32 j=0;j<blocks;j++){
            if(cancelled(h))return busy;
            const auto&node=layout[j];
            auto p=pages.p+u64(directory_page)*j;
            memcpy(p,"INDX",4);w16(p+4,40);w16(p+6,directory_page/512+1);w64(p+16,j*scale);
            u32 at=start;
            if(j<leaves){
                for(u32 v=node.first;v<node.past;v++){k[v].emit(p+at);at+=k[v].slot();}
                terminator(p+at,false);at+=16;
            }else{
                for(u32 child=node.first;child+1<node.past;child++){
                    const auto&key=k[layout[child].boundary];
                    const u32 bytes=key.slot()+8;
                    key.emit(p+at);w16(p+at+8,bytes);w16(p+at+12,1);
                    w64(p+at+bytes-8,child*scale);at+=bytes;
                }
                terminator(p+at,true,(node.past-1)*scale);at+=24;
            }
            key_header(p+24,start-24,at-24,directory_page-24,j>=leaves);
            protect(p);
        }
        root_header(root,56,true,type,rule);terminator(root+32,true,(blocks-1)*scale);
        return b.local(rootkey,root,56,name);
    }
    int index(Builder&b,Keys&keys,Buffer&pages,u32&blocks,bool external){
        return pack_index(b,keys,pages,blocks,external,"$I30",filename,1);
    }
    int index_extents(Builder&b,u64 at,u32 blocks,const char*name="$I30"){
        if(!blocks)return ok;
        TRY(b.extent(indexdata,u64(blocks)*directory_page,g.C,at,name));
        return index_bitmap(b,blocks,name);
    }
    int make_index_map(Buffer&buf,u32 blocks)const{
        if(!blocks)return invalid;
        TRY(buf.alloc(h,align(ceildiv(blocks,8),8)));
        memset(buf.p,255,blocks/8);
        if(blocks%8)buf.p[blocks/8]=u8((1u<<(blocks%8))-1);
        return ok;
    }
    int index_bitmap(Builder&b,u32 blocks,const char*name)const{
        Buffer buf;TRY(make_index_map(buf,blocks));
        return b.local(bits,buf.p,buf.size,name);
    }
