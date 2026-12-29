# SPDX-License-Identifier: GPL-3.0-or-later
# Offline tool for a known blank NTFS 1.0.42 fixture.
import sys
def u(b,i,n):return int.from_bytes(b[i:i+n],'little')
def ms(b,i=0):return u(b,i,2)
def w(b,i=0):return u(b,i,4)
def q(b,i=0):return u(b,i,8)
def runs(a):
 i=ms(a,32);p=0
 while a[i]:
  r=a[i]>>4;l=a[i]&15;i+=1
  n=u(a,i,l);i+=l
  if r:p+=int.from_bytes(a[i:i+r],'little',signed=True)
  i+=r
  yield (p if r else None,n)
def fix(r):
 f=bytearray(r);pos=ms(f,4)
 for i in range(1,ms(f,6)):
  assert f[512*i-2:512*i]==f[pos:pos+2]
  f[512*i-2:512*i]=f[pos+i*2:pos+i*2+2]
 return f
def attrs(r):
 i=ms(r,20)
 while w(r,i)!=0xffffffff:
  a=r[i:i+w(r,i+4)];name=a[ms(a,10):ms(a,10)+a[9]*2].decode('utf-16le')
  yield (w(a),name,a)
  i+=len(a)
class Img:
 def __init__(self,source):
  self.fd=open(source,'rb');self.bs=self.fd.read(512);b=self.bs
  self.c=ms(b,11)*b[13];self.rs=(1<<(256-b[64])) if b[64]>=128 else b[64]*self.c
 def record(self,i):
  self.fd.seek(q(self.bs,48)*self.c+self.rs*i)
  return fix(self.fd.read(self.rs))
 def value(self,a):
  if not a[8]:return a[ms(a,20):ms(a,20)+w(a,16)]
  s=b''
  for l,n in runs(a):
   if l is not None:self.fd.seek(l*self.c);s+=self.fd.read(n*self.c)
  return s[:q(a,48)]
im=Img(sys.argv[1])
def value(i,t,name=''):return next(im.value(a) for k,n,a in attrs(im.record(i)) if (k,n)==(t,name))
out=sys.stdout
print('''// SPDX-License-Identifier: GPL-3.0-or-later
// Default NTFS system data from the repository's NTFS 3.1 format fixtures.
// No executable code, file records, disk addresses or user content.
// See docs/provenance for upstream credits and how to reproduce these tables.
#pragma once
namespace fs::tables {''',file=out)
def put(name,b):
 print('inline constexpr u8 '+name+'[] = {',file=out)
 for i in range(0,len(b),24):print('    '+','.join('0x%02x'%v for v in b[i:i+24])+',',file=out)
 print('};',file=out)
for i,t,s,name in [(3,80,'','acl'),(4,80,'','acl_attr'),(5,80,'','acl_dir'),(4,128,'','attrdef'),(9,144,'$SDH','hash_index'),(9,144,'$SII','id_index'),(10,128,'$Info','case_info'),(24,144,'$O','owner_index'),(24,144,'$Q','quota_index'),(25,144,'$O','object_index'),(26,144,'$R','reparse_index')]:
 b=value(i,t,s)
 if name=='quota_index':b[64:72]=bytes(8)
 put(name,b)
s=value(9,128,'$SDS')
assert s[:252]==s[262144:]
put('sds',s[:252])
c=value(10,128);assert len(c)==131072
ranges=[]
for x in range(65536):
 y=ms(c,2*x)
 if x==y:continue
 if len(ranges) and ranges[-1][1]+1==x and ranges[-1][2]+x-ranges[-1][0]==y:ranges[-1][1]=x
 else:ranges.append([x,x,y])
print('inline constexpr u16 upper[][3]={',file=out)
for row in ranges: print('    {%d,%d,%d},'%tuple(row),file=out)
print('};\n}',file=out)
