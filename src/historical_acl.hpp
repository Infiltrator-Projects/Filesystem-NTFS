// SPDX-License-Identifier: GPL-3.0-or-later
    // Build self-relative descriptors from SID components. The two
    // administrators SIDs are distinct objects at the end of the ACL.
    // Unused ACL capacity is zeroed, including on reformatted volumes.
    int earlier_acl(Buffer&data,bool root,bool writable)const{
        const u32 capacity=root?(middle_boot?256:2048):52;
        TRY(data.alloc(h,20+capacity+32));
        u8*p=data.p;
        auto admin=[](u8*sid){
            sid[0]=1;sid[1]=2;sid[7]=5;w32(sid+8,32);w32(sid+12,544);
        };
        p[0]=1;w16(p+2,0x8004);w32(p+4,20+capacity);w32(p+8,36+capacity);
        w32(p+16,20);p[20]=2;w16(p+22,capacity);w16(p+24,root?4:2);
        auto e=p+28;
        auto allow=[&](u32 authority,u32 rid,u32 mask){
            const u32 n=authority?20:24;
            e[1]=root?3:0;w16(e+2,n);w32(e+4,mask);
            if(authority){e[8]=1;e[9]=1;e[15]=authority;w32(e+16,rid);}
            else admin(e+8);
            e+=n;
        };
        if(root){
            allow(0,0,0x1f01ff);allow(1,0,0x1301bf); // Administrators, Everyone
            allow(3,0,0x1f01ff);allow(5,18,0x1f01ff); // Creator Owner, Local System
        }else{
            const u32 mask=writable?0x12019f:0x120089;
            allow(5,18,mask);allow(0,0,mask);
        }
        admin(p+20+capacity);admin(p+36+capacity);
        return valid_descriptor(p,data.size)?ok:corrupt;
    }
