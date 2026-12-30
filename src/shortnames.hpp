    // SPDX-License-Identifier: GPL-3.0-or-later
    // The input namespace stays UTF-8. These two OEM tables are used
    // only when the host explicitly selects a short-name policy.
    static u32 short_policy(const Host&host){
        if(host.structure_bytes<IFS_FS_HOST_V2_OPTIONS_BYTES||!host.options_bytes||!host.options_data||
           !ifs_fs_format_id_equal(host.options_format_id,id))return 0;
        if(host.options_bytes==10&&same(host.options_data,"shortnames",10))return 1;
        if(host.options_bytes!=14)return 0;
        if(same(host.options_data,"shortnames=437",14))return 437;
        if(same(host.options_data,"shortnames=850",14))return 850;
        return 0;
    }
    static constexpr u16 oem437[128]={
        0x00c7,0x00fc,0x00e9,0x00e2,0x00e4,0x00e0,0x00e5,0x00e7,
        0x00ea,0x00eb,0x00e8,0x00ef,0x00ee,0x00ec,0x00c4,0x00c5,
        0x00c9,0x00e6,0x00c6,0x00f4,0x00f6,0x00f2,0x00fb,0x00f9,
        0x00ff,0x00d6,0x00dc,0x00a2,0x00a3,0x00a5,0x20a7,0x0192,
        0x00e1,0x00ed,0x00f3,0x00fa,0x00f1,0x00d1,0x00aa,0x00ba,
        0x00bf,0x2310,0x00ac,0x00bd,0x00bc,0x00a1,0x00ab,0x00bb,
        0x2591,0x2592,0x2593,0x2502,0x2524,0x2561,0x2562,0x2556,
        0x2555,0x2563,0x2551,0x2557,0x255d,0x255c,0x255b,0x2510,
        0x2514,0x2534,0x252c,0x251c,0x2500,0x253c,0x255e,0x255f,
        0x255a,0x2554,0x2569,0x2566,0x2560,0x2550,0x256c,0x2567,
        0x2568,0x2564,0x2565,0x2559,0x2558,0x2552,0x2553,0x256b,
        0x256a,0x2518,0x250c,0x2588,0x2584,0x258c,0x2590,0x2580,
        0x03b1,0x00df,0x0393,0x03c0,0x03a3,0x03c3,0x00b5,0x03c4,
        0x03a6,0x0398,0x03a9,0x03b4,0x221e,0x03c6,0x03b5,0x2229,
        0x2261,0x00b1,0x2265,0x2264,0x2320,0x2321,0x00f7,0x2248,
        0x00b0,0x2219,0x00b7,0x221a,0x207f,0x00b2,0x25a0,0x00a0,
    };
    static constexpr u16 oem850[128]={
        0x00c7,0x00fc,0x00e9,0x00e2,0x00e4,0x00e0,0x00e5,0x00e7,
        0x00ea,0x00eb,0x00e8,0x00ef,0x00ee,0x00ec,0x00c4,0x00c5,
        0x00c9,0x00e6,0x00c6,0x00f4,0x00f6,0x00f2,0x00fb,0x00f9,
        0x00ff,0x00d6,0x00dc,0x00f8,0x00a3,0x00d8,0x00d7,0x0192,
        0x00e1,0x00ed,0x00f3,0x00fa,0x00f1,0x00d1,0x00aa,0x00ba,
        0x00bf,0x00ae,0x00ac,0x00bd,0x00bc,0x00a1,0x00ab,0x00bb,
        0x2591,0x2592,0x2593,0x2502,0x2524,0x00c1,0x00c2,0x00c0,
        0x00a9,0x2563,0x2551,0x2557,0x255d,0x00a2,0x00a5,0x2510,
        0x2514,0x2534,0x252c,0x251c,0x2500,0x253c,0x00e3,0x00c3,
        0x255a,0x2554,0x2569,0x2566,0x2560,0x2550,0x256c,0x00a4,
        0x00f0,0x00d0,0x00ca,0x00cb,0x00c8,0x0131,0x00cd,0x00ce,
        0x00cf,0x2518,0x250c,0x2588,0x2584,0x00a6,0x00cc,0x2580,
        0x00d3,0x00df,0x00d4,0x00d2,0x00f5,0x00d5,0x00b5,0x00fe,
        0x00de,0x00da,0x00db,0x00d9,0x00fd,0x00dd,0x00af,0x00b4,
        0x00ad,0x00b1,0x2017,0x00be,0x00b6,0x00a7,0x00f7,0x00b8,
        0x00b0,0x00a8,0x00b7,0x00b9,0x00b3,0x00b2,0x25a0,0x00a0,
    };
    static const u16*oem_table(u32 page){return page==437?oem437:page==850?oem850:nullptr;}
    static u8 oem_byte(const u16*table,u16 c){
        if(c<128)return c;
        if(table)for(u32 j=0;j<128;j++)if(table[j]==c)return 128+j;
        return 0;
    }
    // Pairwise UTF-16 fold for the four hexadecimal digits of the
    // collision name. The low digit is written first.
    static u16 short_sum(const u8*name,u32 units){
        u16 sum=0;
        if(units==1)return r16(name);
        for(u32 j=0;j<units;j+=2){
            const u32 pair=u32(r16(name+j*2))*256u+(j+1<units?r16(name+j*2+2):0u);
            sum=u16((sum>>1)+((sum&1)<<15)+pair);
        }
        return sum;
    }
    struct ShortName {
        u8 space=0;
        char alias[37]{};
        bool paired()const{return space==1;}
        int append(Builder&b,const u8*key)const{
            u8 raw[90];memcpy(raw,key,66);
            u32 units;TRY(encode(alias,raw+66,12,units));
            raw[64]=units;raw[65]=2;return b.local(filename,raw,66+2*units);
        }
    };
    int generate_short(u32 parent,const char*name,u32 slot,bool fresh,bool linking,
                       Attr old,Attr partner,ShortName&out)const{
        const auto page=short_policy(h);if(!page)return ok;
        TRY(load_case());
        const auto table=oem_table(page);
        u8 utf[510];u32 units;TRY(encode(name,utf,255,units));
        u32 dot=units,lead=0;
        while(lead<units&&r16(utf+2*lead)=='.')++lead;
        for(u32 j=lead;j<units;j++)if(r16(utf+2*j)=='.')dot=j;
        u16 body[8]{},ext[3]{};u32 count=0,suffix=0;
        bool simple=!lead&&dot<=8&&(dot==units||units-dot<=4);
        for(u32 j=lead;j<units;j++){
            if(j==dot)continue;
            const auto c=r16(utf+2*j);
            if(c<=32||c=='.'||c==127||!oem_byte(table,c)){simple=false;continue;}
            u16 upper=r16(uppercase.p+2*c);
            if(!oem_byte(table,upper)){simple=false;continue;}
            if(c==','||c=='+'||c=='='||c==';'||c=='['||c==']'){upper='_';simple=false;}
            if(j<dot){if(count<8)body[count++]=upper;}
            else if(suffix<3)ext[suffix++]=upper;
        }
        if(simple&&count){
            char plain[9]{};
            for(u32 j=0;j<count;j++)plain[j]=body[j]<128?body[j]:'_';
            if(equal(plain,"CON")||equal(plain,"AUX")||equal(plain,"PRN")||equal(plain,"NUL")||
               (count==4&&(same(plain,"COM",3)||same(plain,"LPT",3))&&plain[3]>='1'&&plain[3]<='9'))
                return invalid;
            out.space=3;return ok;
        }
        // Do not create a second ambiguous pair in the same directory
        // on a multiply linked FILE. Keep its other link independently
        // addressable in the single-name namespace.
        if(!fresh){
            bool already=false;
            TRY(logical_visit(slot,[&](Attr a){
                if(a.type()!=filename||(!linking&&(a.p==old.p||a.p==partner.p)))return ok;
                if(!valid_name(a))return corrupt;
                auto fn=a.value();
                if(r64(fn)==reference(rec(parent))&&(fn[65]==1||fn[65]==2))already=true;
                return ok;
            }));
            if(already)return ok;
        }
        const u16 checksum=short_sum(utf,units);
        const auto previous=!linking&&partner?(old.value()[65]==2?old:partner):Attr{};
        // Four decimal tails precede the folded prefix. Short stems
        // receive the fold immediately. The final decimal tail must fit
        // within the eight-byte base, even when it reaches two digits.
        const u32 ordinary=count>2?4:0;
        for(u32 try_no=1;try_no<=ordinary+999999;try_no++){
            if(cancelled(h))return busy;
            const bool hashed=try_no>ordinary;
            u32 serial=hashed?try_no-ordinary:try_no;
            u8 digits[6];u32 n=0;
            do{digits[n++]='0'+serial%10;serial/=10;}while(serial);
            u8 raw[24];u32 used=0;
            auto add=[&](u16 v){w16(raw+2*used++,v);};
            for(u32 j=0;j<min(count,hashed?2:6)&&used<7-n;j++)add(body[j]);
            if(hashed)for(u32 j=0;j<4&&used<7-n;j++)add("0123456789ABCDEF"[(checksum>>(4*j))&15]);
            add('~');while(n)add(digits[--n]);
            if(suffix){add('.');for(u32 j=0;j<suffix;j++)add(ext[j]);}
            TRY(decode(raw,used,out.alias,sizeof out.alias));
            u32 other=0;const int rc=lookup(parent,out.alias,other);
            if(rc&&rc!=missing)return rc;
            if(rc==missing||(other==slot&&previous&&r64(previous.value())==reference(rec(parent))&&
                previous.value()[64]==used&&same(previous.value()+66,raw,2*used))){
                out.space=1;return ok;
            }
        }
        return full;
    }
