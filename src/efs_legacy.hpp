// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
// Existing EFS files only. These routines process native sectors after
// credential and envelope validation. There is no legacy file creator.
// DES tables and bit numbering follow FIPS 46-3. The DES-X expansion
// below is specific to Windows EFS, with the one-block RFC 1321 digest.
namespace fs {
struct LegacyEfs {
    u64 keys[3][16]{},input=0,output=0;
    bool desx=false,write_data=false;
    LegacyEfs()=default;
    LegacyEfs(const LegacyEfs&)=delete;
    ~LegacyEfs(){EfsCipher::clear(this,sizeof *this);}
    template<size_t N>static u64 select_bits(u64 x,u32 width,const u8(&table)[N]){
        u64 y=0;
        for(auto bit:table)y=(y<<1)|((x>>(width-bit))&1);
        return y;
    }
    void schedule(u32 which,const u8*bytes){
        static constexpr u8 pc1[56]={
            57,49,41,33,25,17,9,1,58,50,42,34,26,18,
            10,2,59,51,43,35,27,19,11,3,60,52,44,36,
            63,55,47,39,31,23,15,7,62,54,46,38,30,22,
            14,6,61,53,45,37,29,21,13,5,28,20,12,4};
        static constexpr u8 pc2[48]={
            14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
            41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32};
        const u64 k=select_bits(get(bytes,8,true),64,pc1);
        u32 c=k>>28,d=k&0xfffffff;
        for(u32 i=0;i<16;i++){
            const u32 n=(i==0||i==1||i==8||i==15)?1:2;
            c=((c<<n)|(c>>(28-n)))&0xfffffff;
            d=((d<<n)|(d>>(28-n)))&0xfffffff;
            keys[which][i]=select_bits((u64(c)<<28)|d,56,pc2);
        }
    }
    static u32 round_function(u32 x,u64 k){
        static constexpr u8 expand[48]={
            32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
            16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1};
        static constexpr u8 perm[32]={16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
                                      2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25};
        // Build bit planes at compile time. All memory addresses in the
        // substitution step are independent of the input and the key.
        struct Planes {
            u64 bits[8][4]{};
            constexpr Planes(){
                constexpr const char* rows[8]={
                    "e4d12fb83a6c5907" "0f74e2d1a6cb9538" "41e8d62bfc973a50" "fc8249175b3ea06d",
                    "f18e6b34972dc05a" "3d47f28ec01a69b5" "0e7ba4d158c6932f" "d8a13f42b67c05e9",
                    "a09e63f51dc7b428" "d709346a285ecbf1" "d6498f30b12c5ae7" "1ad069874fe3b52c",
                    "7de3069a1285bc4f" "d8b56f03472c1ae9" "a690cb7df13e5284" "3f06a1d8945bc72e",
                    "2c417ab6853fd0e9" "eb2c47d150fa3986" "421bad78f9c5630e" "b8c71e2d6f09a453",
                    "c1af92680d34e75b" "af427c9561de0b38" "9ef528c3704a1db6" "432c95fabe17608d",
                    "4b2ef08d3c975a61" "d0b7491ae35c2f86" "14bdc37eaf680592" "6bd814a7950fe23c",
                    "d2846fb1a93e50c7" "1fd8a374c56b0e92" "7b419ce206adf358" "21e74a8dfc90356b"};
                for(u32 box=0;box<8;box++)for(u32 i=0;i<64;i++){
                    const char c=rows[box][(i&32)+((i&1)<<4)+((i>>1)&15)];
                    const u32 v=c<='9'?c-'0':c-'a'+10;
                    for(u32 bit=0;bit<4;bit++)bits[box][bit]|=u64((v>>bit)&1)<<i;
                }
            }
        };
        static constexpr Planes s{};
        const u64 y=select_bits(x,32,expand)^k;
        u32 z=0;
        for(u32 box=0;box<8;box++){
            const u32 i=(y>>(42-box*6))&63;
            z<<=4;
            for(u32 b=0;b<4;b++)z|=((s.bits[box][b]>>i)&1)<<b;
        }
        return select_bits(z,32,perm);
    }
    u64 block(u64 x,u32 which,bool reverse)const{
        static constexpr u8 ip[64]={
            58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
            62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
            57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
            61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7};
        static constexpr u8 fp[64]={
            40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
            38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
            36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
            34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25};
        const auto t=select_bits(x,64,ip);
        u32 left=t>>32,right=t;
        for(u32 i=0;i<16;i++){
            u32 next=left^round_function(right,keys[which][reverse?15-i:i]);
            left=right;right=next;
        }
        return select_bits((u64(right)<<32)|left,64,fp);
    }
    // Both Windows salt strings include a terminating zero. The input
    // is exactly 28 bytes so no variable-length hash API is needed.
    static void expand(const u8*key,const char(&salt)[12],u32*out){
        static constexpr u32 constants[64]={
            0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
            0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
            0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
            0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
            0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
            0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
            0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
            0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
        static constexpr u8 rotations[16]={7,12,17,22,5,9,14,20,4,11,16,23,6,10,15,21};
        u32 words[16]{};
        memcpy(words,key,16);memcpy(words+4,salt,12);
        words[7]=128;words[14]=224;
        u32 a=0x67452301,b=0xefcdab89,c=0x98badcfe,d=0x10325476;
        for(u32 i=0;i<64;i++){
            u32 f,j;
            if(i<16){f=(b&c)|(~b&d);j=i;}
            else if(i<32){f=(b&d)|(c&~d);j=(5*i+1)&15;}
            else if(i<48){f=b^c^d;j=(3*i+5)&15;}
            else{f=c^(b|~d);j=(7*i)&15;}
            const u32 n=rotations[(i/16)*4+(i&3)];
            const u32 sum=a+f+words[j]+constants[i];
            a=d;d=c;c=b;b+=(sum<<n)|(sum>>(32-n));
        }
        out[0]=a+0x67452301;out[1]=b+0xefcdab89;
        out[2]=c+0x98badcfe;out[3]=d+0x10325476;
        EfsCipher::clear(words,sizeof words);
    }
    void init(u32 algorithm,const u8*key){
        desx=algorithm==0x6604;
        if(!desx){
            for(u32 j=0;j<3;j++)schedule(j,key+8*j);
            return;
        }
        u32 md[4];
        expand(key,"Dan Simon  ",md);
        md[0]^=md[1];md[1]=md[2]^md[3];
        schedule(0,(const u8*)md);
        expand(key,"Scott Field",md);
        output=get((const u8*)md,8,true);input=get((const u8*)md+8,8,true);
        EfsCipher::clear(md,sizeof md);
    }
    // Preserve the original file cipher, file key and envelope. Only
    // the trusted host may authorise changes to an existing file.
    void write_sector(u8*p,u64 offset)const{
        u64 previous=__builtin_bswap64(0x169119629891ad13ULL+offset);
        for(u32 i=0;i<512;i+=8){
            const u64 plain=get(p+i,8,true)^previous;
            previous=desx?block(plain^input,0,true)^output:
                          block(block(block(plain,0,false),1,true),2,false);
            w64(p+i,__builtin_bswap64(previous));
        }
    }
    void read_sector(u8*p,u64 offset)const{
        u64 previous=__builtin_bswap64(0x169119629891ad13ULL+offset);
        for(u32 i=0;i<512;i+=8){
            const u64 current=get(p+i,8,true);
            // EFS DES-X specifies the forward DES permutation on read.
            const auto plain=desx?block(current^output,0,false)^input:
                                  block(block(block(current,2,true),1,false),0,true);
            w64(p+i,__builtin_bswap64(plain^previous));previous=current;
        }
    }
};
}
