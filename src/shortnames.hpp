    // SPDX-License-Identifier: GPL-3.0-or-later
    // The input namespace stays UTF-8. OEM tables are used
    // only when the host explicitly selects a short-name policy.
    struct CreationPolicy {
        u32 page=0;const u8*sd=nullptr;u32 bytes=0;
        const u8*server[2]{};const u8*classes[2]{};
        bool resident_log=false,share_delete=false,share_modes=false,rename_replace=false;
        bool delay_atime=false,follow_links=false,win32_names=false,posix_names=false;
        u32 path_units=32766;u8 link_drive=0;bool lx_root=false;
    };
    static bool creation_policy(const Host&host,CreationPolicy&policy){
        if(host.structure_bytes<IFS_FS_HOST_V2_OPTIONS_BYTES||!host.options_bytes)return true;
        if(!host.options_data||!ifs_fs_format_id_equal(host.options_format_id,id))return false;
        const auto p=(const u8*)host.options_data;const auto n=host.options_bytes;
        u32 pos=0;
        if(n>=11&&same(p,"logresident",11)){
            policy.resident_log=true;pos=11;
            if(n==pos)return true;
            if(p[pos++]!=',')return false;
        }
        if(n-pos>=10&&same(p+pos,"sharemodes",10)){
            policy.share_modes=policy.share_delete=true;pos+=10;
            if(n==pos)return true;
            if(p[pos++]!=',')return false;
        }else if(n-pos>=11&&same(p+pos,"sharedelete",11)){
            policy.share_delete=true;pos+=11;
            if(n==pos)return true;
            if(p[pos++]!=',')return false;
        }
        if(!policy.resident_log&&n-pos>=14&&same(p+pos,"rename_replace",14)){
            policy.rename_replace=true;pos+=14;
            if(n==pos)return true;
            if(p[pos++]!=',')return false;
        }
        if(!policy.resident_log&&n-pos>=10&&same(p+pos,"delayatime",10)){
            if(!(host.capabilities&IFS_FS_HOST_CLOCK)||!host.realtime_ns)return false;
            policy.delay_atime=true;pos+=10;
            if(n==pos)return true;
            if(p[pos++]!=',')return false;
        }
        if(n-pos>=11&&same(p+pos,"followlinks",11)){
            policy.follow_links=true;pos+=11;
            if(pos<n&&p[pos]=='='){
                if(++pos==n)return false;
                auto drive=p[pos++];
                if(drive>='a'&&drive<='z')drive-='a'-'A';
                if(drive<'A'||drive>'Z')return false;
                policy.link_drive=drive;
            }
            if(n-pos>=7&&same(p+pos,",lxroot",7)){
                policy.lx_root=true;pos+=7;
            }
            if(n==pos)return true;
            if(p[pos++]!=',')return false;
        }
        if(n-pos>=10&&same(p+pos,"posixnames",10)){
            policy.posix_names=true;pos+=10;
            if(n==pos)return true;
            if(p[pos++]!=',')return false;
        }
        if(!policy.posix_names&&n-pos>=10&&same(p+pos,"win32names",10)){
            policy.win32_names=true;pos+=10;
            // The host knows how much of its path budget a drive, UNC
            // share or namespace prefix has consumed before dispatch.
            if(n>pos&&p[pos]=='='){
                if(++pos==n||p[pos]<'1'||p[pos]>'9')return false;
                u32 units=0;
                while(pos<n&&p[pos]>='0'&&p[pos]<='9'){
                    units=10*units+p[pos++]-'0';
                    if(units>32766)return false;
                }
                policy.path_units=units;
            }
            if(n==pos)return true;
            if(p[pos++]!=',')return false;
        }
        if(!policy.posix_names&&n-pos>=10&&same(p+pos,"shortnames",10)){
            pos+=10;policy.page=1;
            if(n>pos&&p[pos]=='='){
                const auto begin=++pos;
                if(pos==n||p[pos]=='0')return false;
                policy.page=0;
                while(pos<n&&p[pos]>='0'&&p[pos]<='9'){
                    if(pos-begin==4)return false;
                    policy.page=policy.page*10+p[pos++]-'0';
                }
                if(pos-begin<3||!oem_table(policy.page))return false;
            }
            if(pos==n)return true;
            if(p[pos++]!=',')return false;
        }
        // Class GUIDs and the two server SIDs are byte sequences.
        // Use their exact lengths before looking for the next separator.
        if(n-pos>=40&&same(p+pos,"classes=",8)){
            pos+=8;policy.classes[0]=p+pos;policy.classes[1]=p+pos+16;pos+=32;
            if(n==pos)return true;
            if(p[pos++]!=',')return false;
        }
        if(n-pos>=7&&same(p+pos,"server=",7)){
            pos+=7;
            for(auto&principal:policy.server){
                const u32 length=sid_size(p+pos,n-pos);
                if(!length)return false;
                principal=p+pos;pos+=length;
            }
            if(pos==n||p[pos++]!=',')return false;
        }
        // The descriptor is the final binary field. Never search it
        // for commas, NULs or other option delimiters.
        if(n-pos<8||!same(p+pos,"creator=",8))return false;
        policy.sd=p+pos+8;policy.bytes=n-pos-8;
        return valid_descriptor(policy.sd,policy.bytes)&&r32(policy.sd+4)&&
               r32(policy.sd+8)&&r32(policy.sd+16);
    }
    CreationPolicy creation{};
#include "oem.hpp"
#include "double-oem.hpp"
    // Match the device stem before the first extension. This policy
    // governs new names only. Existing names must remain removable.
    static bool device_stem(const u8*utf,u32 units){
        u32 n=0;
        while(n<units&&r16(utf+2*n)!='.')++n;
        while(n&&r16(utf+2*n-2)==' ')--n;
        if(n!=3&&n!=4)return false;
        char stem[4]{};
        for(u32 i=0;i<3;i++){
            auto c=r16(utf+2*i);
            if(c>=128)return false;
            stem[i]=char(c>='a'&&c<='z'?c-32:c);
        }
        if(n==3)return equal(stem,"CON")||equal(stem,"PRN")||equal(stem,"AUX")||equal(stem,"NUL");
        const u16 c=r16(utf+6);
        return (equal(stem,"COM")||equal(stem,"LPT"))&&
               ((c>='1'&&c<='9')||c==0xb9||c==0xb2||c==0xb3);
    }
    u8 oem_byte(const u16*table,u16 c)const{
        if(creation.page==864){
            if(c==0x066a)return 0x25;
            if(c==0x25)return 0;
        }
        if(c<128)return c;
        if(table)for(u32 j=0;j<128;j++)if(table[j]==c)return 128+j;
        return 0;
    }
    static bool included(const u64*bits,u32 position){
        return (bits[position/64]>>(position%64))&1;
    }
    u32 oem_width(const u16*table,u16 c)const{
        if(oem_byte(table,c))return 1;
        const auto db=double_page(creation.page);
        return db&&included(db->unicode,c)?2:0;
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
        const auto page=creation.page;if(!page||sensitive(parent))return ok;
        TRY(load_case());
        const auto table=oem_table(page);
        u8 utf[510];u32 units;TRY(encode(name,utf,255,units));
        u32 dot=units,lead=0;
        while(lead<units&&r16(utf+2*lead)=='.')++lead;
        for(u32 j=lead;j<units;j++)if(r16(utf+2*j)=='.')dot=j;
        u16 body[8]{},ext[3]{};u32 count=0,suffix=0;
        u32 base_bytes=0,ext_bytes=0;
        bool simple=!lead&&dot<=8&&(dot==units||units-dot<=4);
        for(u32 j=lead;j<units;j++){
            if(j==dot)continue;
            const auto c=r16(utf+2*j);
            if(c<=32||c=='.'||c==127||!oem_width(table,c)){simple=false;continue;}
            u16 upper=r16(uppercase.p+2*c);
            const u32 width=oem_width(table,upper);
            if(!width){simple=false;continue;}
            if(c==','||c=='+'||c=='='||c==';'||c=='['||c==']'){upper='_';simple=false;}
            if(j<dot){
                base_bytes+=width;
                if(base_bytes<=8)body[count++]=upper;else simple=false;
            }else{
                ext_bytes+=width;
                if(ext_bytes<=3)ext[suffix++]=upper;else simple=false;
            }
        }
        if(simple&&count){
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
            u32 budget=7-n;
            for(u32 j=0;j<count;j++){
                const u32 width=oem_width(table,body[j]);
                if(width>budget||(hashed&&7-n-budget+width>2))break;
                add(body[j]);budget-=width;
            }
            if(hashed)for(u32 j=0;j<4&&j<budget;j++)add("0123456789ABCDEF"[(checksum>>(4*j))&15]);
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
