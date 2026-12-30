// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
// GCC's intrinsic headers include optional hosted allocation helpers.
// This freestanding module uses only the vector and cipher intrinsics.
#if !__STDC_HOSTED__ && defined(__GNUC__) && !defined(__clang__)
#define _MM_MALLOC_H_INCLUDED
#endif
#include <wmmintrin.h>
#include <cpuid.h>
namespace fs {
// Windows AES-256 EFS operates on 512-byte sectors even on larger
// logical-sector hosts. Use the processor's AES instructions only.
struct EfsCipher {
    __m128i round[15],inverse[15];
    static void clear(void*p,size_t n){
        volatile u8*dst=(volatile u8*)p;
        while(n--)*dst++=0;
    }
    EfsCipher()=default;
    EfsCipher(const EfsCipher&)=delete;
    ~EfsCipher(){clear(this,sizeof *this);}
    static bool available(){
        u32 a=0,b=0,c=0,d=0;
        return __get_cpuid(1,&a,&b,&c,&d)&&(c&bit_AES);
    }
    static __m128i prefix(__m128i x){
        x=_mm_xor_si128(x,_mm_slli_si128(x,4));
        return _mm_xor_si128(x,_mm_slli_si128(x,8));
    }
    template<int N,int C>__attribute__((target("aes"))) void expand(){
        const auto assist=_mm_aeskeygenassist_si128(round[N-1],C);
        round[N]=_mm_xor_si128(prefix(round[N-2]),_mm_shuffle_epi32(assist,0xff));
        if constexpr(N<14){
            const auto second=_mm_aeskeygenassist_si128(round[N],0);
            round[N+1]=_mm_xor_si128(prefix(round[N-1]),_mm_shuffle_epi32(second,0xaa));
        }
    }
    __attribute__((target("aes"))) void init(const u8*key){
        round[0]=_mm_loadu_si128((const __m128i*)key);
        round[1]=_mm_loadu_si128((const __m128i*)(key+16));
        expand<2,1>();expand<4,2>();expand<6,4>();expand<8,8>();
        expand<10,16>();expand<12,32>();expand<14,64>();
        for(u32 i=1;i<14;i++)inverse[i]=_mm_aesimc_si128(round[i]);
    }
    __attribute__((target("aes"))) void sector(u8*p,u64 offset,bool encrypt)const{
        auto prev=_mm_set_epi64x(0x1989adbe44918961ULL+offset,0x5816657be9161312ULL+offset);
        for(u32 i=0;i<512;i+=16){
            auto ptr=(__m128i*)(p+i);
            const auto src=_mm_loadu_si128(ptr);
            __m128i dst;
            if(encrypt){
                dst=_mm_xor_si128(_mm_xor_si128(src,prev),round[0]);
                for(u32 j=1;j<14;j++)dst=_mm_aesenc_si128(dst,round[j]);
                dst=_mm_aesenclast_si128(dst,round[14]);prev=dst;
            }else{
                dst=_mm_xor_si128(src,round[14]);
                for(u32 j=13;j;j--)dst=_mm_aesdec_si128(dst,inverse[j]);
                dst=_mm_xor_si128(_mm_aesdeclast_si128(dst,round[0]),prev);prev=src;
            }
            _mm_storeu_si128(ptr,dst);
        }
    }
};
struct SecretBuffer : Buffer {
    ~SecretBuffer(){if(p)EfsCipher::clear(p,size);}
};
}
