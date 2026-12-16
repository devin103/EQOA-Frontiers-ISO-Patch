import struct, collections, os, sys, json
import importlib.util as _ilu
_PDPATH=os.environ.get("PYDES", os.path.join(os.path.dirname(os.path.abspath(__file__)),"pydes_min.py"))
_sp=_ilu.spec_from_file_location('pd',_PDPATH);_pd=_ilu.module_from_spec(_sp);_sp.loader.exec_module(_pd)
_pydes_cbc=_pd.des_cbc_dec
# --- self-contained UTIL.REL loader + linker (no pre-linked blob needed) ---
orig=open(os.environ["UTILFILE"],"rb").read()
uo=lambda o: struct.unpack_from('<I',orig,o)[0]
symtab=0x130758; nsyms=uo(0x10); reltab=0xfed84; nrel=uo(0x08)
def _link(src):
    d=bytearray(src)
    g=lambda o: struct.unpack_from('<I',d,o)[0]
    w=lambda o,v: struct.pack_into('<I',d,o,v&0xffffffff)
    sa=[0]*nsyms
    for i in range(nsyms):
        sa[i]=g(symtab+i*12+4)
    for i in range(nrel):
        o=reltab+i*12; off=g(o); info=g(o+4); add=g(o+8)
        if off+4>len(d): continue
        si=info>>8; ty=info&0xff
        if si==0: tgt=add
        else:
            base=sa[si] if si<nsyms else 0
            if base==0: continue
            tgt=base+add
        ins=g(off)
        if ty==2: w(off,tgt)
        elif ty==4: w(off,(ins&0xFC000000)|((tgt>>2)&0x03FFFFFF))
        elif ty==5: w(off,(ins&0xFFFF0000)|(((tgt+0x8000)>>16)&0xffff))
        elif ty==6: w(off,(ins&0xFFFF0000)|(tgt&0xffff))
    return bytes(d)
linked=_link(orig)
def cstr(o):
    e=orig.find(b'\0',o); return orig[o:e].decode('latin1','replace')
sym_name=[cstr(uo(symtab+i*12)) if uo(symtab+i*12)<len(orig) else '' for i in range(nsyms)]
relo={}
for i in range(nrel):
    o=reltab+i*12; relo[uo(o)]=(uo(o+4)>>8, uo(o+4)&0xff)
def import_at(pc):
    e=relo.get(pc)
    if e and e[1]==4 and 0<e[0]<nsyms: return sym_name[e[0]]
    return None

MEMSZ=192*1024*1024
mem=bytearray(MEMSZ); mem[0:len(linked)]=linked
MASK=(1<<64)-1
def s64(v): v&=MASK; return v-(1<<64) if v>>63 else v
def s32(v): v&=0xffffffff; return v-(1<<32) if v>>31 else v
def pa(a):
    # PS2 EE: 0x2000_0000 and 0x3000_0000 segments are uncached mirrors of main RAM.
    a&=0xffffffff
    if   0x20000000<=a<0x30000000: a-=0x20000000
    elif 0x30000000<=a<0x40000000: a-=0x30000000
    return a
def rb(a,n): a=pa(a); return int.from_bytes(mem[a:a+n],'little')
def wb(a,n,v): a=pa(a); mem[a:a+n]=(v&((1<<(8*n))-1)).to_bytes(n,'little')
HIST=[]
reg=[0]*33; HILO=[0,0]; HILO1=[0,0]; UNK=set(); callcount=collections.Counter()
HEAP=[0x3000000]; HANDLE=[0]
def do_malloc(n):
    p=(HEAP[0]+15)&~15; HEAP[0]=p+((n+15)&~15)+32; return p
RS=[1]
import os
ILINKID=bytes.fromhex(os.environ.get('ILINK','0000000000000000'))
ILINKID2=bytes.fromhex(os.environ.get('ILINK2','0000000000000000'))
def c_rand():
    RS[0]=(RS[0]*1103515245+12345)&0xffffffff; return (RS[0]>>16)&0x7fff
missed=collections.Counter()

def imp(name,pc):
    a0,a1,a2,a3=reg[4]&0xffffffff,reg[5]&0xffffffff,reg[6]&0xffffffff,reg[7]&0xffffffff
    callcount[name]+=1
    if name=='FlushCache': return 0
    if name in('memcpy','memmove'):
        if a0==0x1800000 and a2>0x1000 and KS['SHIFT'] is None:
            KS['SHIFT']=(a1-0x1800000)&0xffffffff   # final content relocation: src=IN+SHIFT
        d0=pa(a0);s0=pa(a1); mem[d0:d0+a2]=mem[s0:s0+a2]; return a0
    if name=='memset':
        d0=pa(a0); mem[d0:d0+a2]=bytes([a1&0xff])*a2; return a0
    if name=='memcmp':
        p0=pa(a0);p1=pa(a1)
        if a1==0xbe5a0 or a0==0xbe5a0:
            eq=bytes(mem[p0:p0+a2])==bytes(mem[p1:p1+a2])
            print('KEYMAC a2=%d computed=%s expected=%s %s'%(a2,bytes(mem[p0:p0+a2]).hex(),bytes(mem[p1:p1+a2]).hex(),'MATCH' if eq else 'no'))
        for i in range(a2):
            d=mem[p0+i]-mem[p1+i]
            if d: return s32(d)&MASK
        return 0
    if name=='malloc': return do_malloc(a0)
    if name=='memalign': return do_malloc(a1)
    if name=='realloc':
        if a0==0: return do_malloc(a1)
        if a1==0: return 0
        np=do_malloc(a1); mem[np:np+a1]=mem[a0:a0+a1]; return np
    if name=='calloc':
        n=a0*a1; p=do_malloc(n); mem[p:p+n]=bytes(n); return p
    if name=='free': return 0
    if name=='srand': RS[0]=a0&0xffffffff; return 0
    if name=='rand': return c_rand()
    if name=='sceCdReadClock':
        mem[a0:a0+8]=bytes(8); return 1
    if name=='strlen':
        n=0
        while mem[a0+n]!=0: n+=1
        return n
    if name in('strcpy','strcat'):
        base=a0; d=a0
        if name=='strcat':
            while mem[d]!=0: d+=1
        i=0
        while True:
            c=mem[a1+i]; mem[d+i]=c; i+=1
            if c==0: break
        return base
    if name in('strcmp','strncmp'):
        lim=a2 if name=='strncmp' else 1<<30; i=0
        while i<lim:
            x=mem[a0+i]; y=mem[a1+i]
            if x!=y: return s32(x-y)&MASK
            if x==0: break
            i+=1
        return 0
    if name in('strncpy',):
        for i in range(a2):
            c=mem[a1+i] if True else 0; mem[a0+i]=c
            if c==0: break
        return a0
    if name in('CreateThread','CreateSema','StartThread','GetThreadId'):
        HANDLE[0]+=1; return HANDLE[0]
    if name in('SignalSema','WaitSema','PollSema','DeleteSema','DeleteThread','TerminateThread'): return 0
    if name=='_sceCd_scmd_prechk': return 1
    if name in('sceCdReadConsoleID','sceCdReadGUID','sceCdRI','sceCdReadILinkID'):
        if a0: mem[a0:a0+8]=bytes(8)   # zero console id
        return 1
    if name=='sceSifCallRpc':
        recv=reg[9]&0xffffffff; rsize=reg[10]&0xffffffff
        if recv and rsize<0x1000: mem[recv:recv+rsize]=bytes(rsize)  # zero-filled console read
        return 0
    if name=='sceSifBindRpc': return 0
    if name=='__errno': return 0x2f00000
    if name in('scePrintf','sprintf','printf','getpid'): return 0
    if name=='__udivdi3':
        num=a0|(a1<<32); den=a2|(a3<<32); q=num//den if den else 0
        reg[5]=(q>>32)&0xffffffff; return q&0xffffffff
    if name=='__umoddi3':
        num=a0|(a1<<32); den=a2|(a3<<32); r=num%den if den else 0
        reg[5]=(r>>32)&0xffffffff; return r&0xffffffff
    missed[name]+=1
    return 0

def d2b(x):
    try: return struct.unpack('<Q',struct.pack('<d',x))[0]
    except (OverflowError,ValueError): return 0x7ff0000000000000
def b2d(x): return struct.unpack('<d',struct.pack('<Q',x&MASK))[0]
def f2b(x):
    try: return struct.unpack('<I',struct.pack('<f',x))[0]
    except (OverflowError,ValueError): return 0x7f800000
def b2f(x): return struct.unpack('<f',struct.pack('<I',x&0xffffffff))[0]
SF={0xe9e8,0xe928,0xe980,0xec90,0xef60,0xf0b0,0xef10,0xf1b8,0xfdb0,0xfdf0}
def softfloat(pc):
    a0=reg[4]&MASK; a1=reg[5]&MASK
    if pc==0xe9e8: return d2b(b2d(a0)*b2d(a1))        # dpmul
    if pc==0xe928: return d2b(b2d(a0)+b2d(a1))        # dpadd
    if pc==0xe980: return d2b(b2d(a0)-b2d(a1))        # dpsub
    if pc==0xec90:                                     # dpdiv
        y=b2d(a1); return d2b(b2d(a0)/y) if y!=0 else 0x7ff0000000000000
    if pc==0xef60: return d2b(float(s32(a0)))          # litodp
    if pc==0xf0b0:                                     # dptoul
        v=b2d(a0)
        try: return int(v)&MASK
        except (ValueError,OverflowError): return 0
    if pc==0xef10:                                     # dpcmp -> -1/0/1
        x,y=b2d(a0),b2d(a1); return 0 if x==y else (1 if x>y else MASK)
    if pc==0xf1b8: return f2b(b2d(a0))&0xffffffff      # dptofp (double->single)
    if pc==0xfdb0: return d2b(b2f(a0&0xffffffff))      # fptodp (single->double)
    if pc==0xfdf0: return (a0*a1)&MASK                 # __muldi3
    return 0

def parse_rsa_pub(der):
    # returns (N,E). Handles SubjectPublicKeyInfo or bare RSAPublicKey.
    try:
        def rdlen(b,i):
            l=b[i]; i+=1
            if l&0x80:
                nn=l&0x7f; l=int.from_bytes(b[i:i+nn],'big'); i+=nn
            return l,i
        # find the RSAPublicKey SEQUENCE {INTEGER,INTEGER}
        i=0
        if der[0]==0x30:
            _,i=rdlen(der,i+1)
            if der[i]==0x30:  # SubjectPublicKeyInfo: skip AlgId seq, then BIT STRING
                al,i=rdlen(der,i+1); i+=al
                assert der[i]==0x03; bl,i=rdlen(der,i+1); i+=1  # BIT STRING, skip unused-bits byte
                assert der[i]==0x30; _,i=rdlen(der,i+1)
            # now at INTEGER n
        assert der[i]==0x02; ml,i=rdlen(der,i+1); mod=der[i:i+ml]; i+=ml
        assert der[i]==0x02; el,i=rdlen(der,i+1); exp=der[i:i+el]
        return int.from_bytes(mod,'big'), int.from_bytes(exp,'big')
    except Exception:
        return None,None

def execute(instr,pc):
    reg[0]=0
    op=instr>>26
    rs=(instr>>21)&31; rt=(instr>>16)&31; rd=(instr>>11)&31; sa=(instr>>6)&31
    imm=instr&0xffff; simm=imm-0x10000 if imm>>15 else imm
    R=reg
    br=None
    if op==0:
        f=instr&0x3f
        if   f==0x00: R[rd]=s32(R[rt]<<sa)&MASK
        elif f==0x02: R[rd]=s32((R[rt]&0xffffffff)>>sa)&MASK
        elif f==0x03: R[rd]=s32(s32(R[rt])>>sa)&MASK
        elif f==0x04: R[rd]=s32(R[rt]<<(R[rs]&31))&MASK
        elif f==0x06: R[rd]=s32((R[rt]&0xffffffff)>>(R[rs]&31))&MASK
        elif f==0x07: R[rd]=s32(s32(R[rt])>>(R[rs]&31))&MASK
        elif f==0x08: br=('j',R[rs]&0xffffffff)
        elif f==0x09: R[rd]=R[32]; br=('j',R[rs]&0xffffffff)
        elif f==0x0a:
            if R[rt]==0: R[rd]=R[rs]
        elif f==0x0b:
            if R[rt]!=0: R[rd]=R[rs]
        elif f==0x10: R[rd]=HILO[0]
        elif f==0x12: R[rd]=HILO[1]
        elif f==0x18: pr=s32(R[rs])*s32(R[rt]); HILO[1]=s32(pr&0xffffffff)&MASK; HILO[0]=s32((pr>>32)&0xffffffff)&MASK; R[rd]=HILO[1] if rd else R[rd]
        elif f==0x19: pr=(R[rs]&0xffffffff)*(R[rt]&0xffffffff); HILO[1]=s32(pr&0xffffffff)&MASK; HILO[0]=s32((pr>>32)&0xffffffff)&MASK; R[rd]=HILO[1] if rd else R[rd]
        elif f==0x1a:
            a=s32(R[rs]); b=s32(R[rt])
            if b:
                q=abs(a)//abs(b); q=-q if (a<0)!=(b<0) else q
                HILO[1]=s32(q)&MASK; HILO[0]=s32(a-q*b)&MASK
        elif f==0x1b:
            a=R[rs]&0xffffffff; b=R[rt]&0xffffffff
            if b: HILO[1]=s32(a//b)&MASK; HILO[0]=s32(a%b)&MASK
        elif f in(0x20,0x21): R[rd]=s32(R[rs]+R[rt])&MASK
        elif f in(0x22,0x23): R[rd]=s32(R[rs]-R[rt])&MASK
        elif f==0x24: R[rd]=R[rs]&R[rt]
        elif f==0x25: R[rd]=R[rs]|R[rt]
        elif f==0x26: R[rd]=R[rs]^R[rt]
        elif f==0x27: R[rd]=(~(R[rs]|R[rt]))&MASK
        elif f==0x2a: R[rd]=1 if s64(R[rs])<s64(R[rt]) else 0
        elif f==0x2b: R[rd]=1 if (R[rs]&MASK)<(R[rt]&MASK) else 0
        elif f==0x2d: R[rd]=(R[rs]+R[rt])&MASK
        elif f==0x2f: R[rd]=(R[rs]-R[rt])&MASK
        elif f==0x14: R[rd]=(R[rt]<<(R[rs]&63))&MASK
        elif f==0x16: R[rd]=(R[rt]&MASK)>>(R[rs]&63)
        elif f==0x17: R[rd]=s64(R[rt])>>(R[rs]&63)&MASK
        elif f==0x38: R[rd]=(R[rt]<<sa)&MASK
        elif f==0x3a: R[rd]=(R[rt]&MASK)>>sa
        elif f==0x3b: R[rd]=s64(R[rt])>>sa&MASK
        elif f==0x3c: R[rd]=(R[rt]<<(sa+32))&MASK
        elif f==0x3e: R[rd]=(R[rt]&MASK)>>(sa+32)
        elif f==0x3f: R[rd]=s64(R[rt])>>(sa+32)&MASK
        else: UNK.add(('spec',hex(f)))
    elif op==1:
        o=simm<<2
        if rt==0: br=('c',o,s32(R[rs])<0,False)
        elif rt==1: br=('c',o,s32(R[rs])>=0,False)
        elif rt==2: br=('c',o,s32(R[rs])<0,True)
        elif rt==3: br=('c',o,s32(R[rs])>=0,True)
        elif rt==0x11: R[31]=R[32]; br=('c',o,s32(R[rs])>=0,False)
        else: UNK.add(('regimm',hex(rt)))
    elif op==0x1c:   # EE MMI (second multiplier + SIMD)
        f=instr&0x3f
        if   f==0x18: pr=s32(R[rs])*s32(R[rt]); HILO1[1]=s32(pr&0xffffffff)&MASK; HILO1[0]=s32((pr>>32)&0xffffffff)&MASK; R[rd]=HILO1[1] if rd else R[rd]  # mult1
        elif f==0x19: pr=(R[rs]&0xffffffff)*(R[rt]&0xffffffff); HILO1[1]=s32(pr&0xffffffff)&MASK; HILO1[0]=s32((pr>>32)&0xffffffff)&MASK; R[rd]=HILO1[1] if rd else R[rd]  # multu1
        elif f==0x1a:
            a=s32(R[rs]); b=s32(R[rt])
            if b:
                q=abs(a)//abs(b); q=-q if (a<0)!=(b<0) else q
                HILO1[1]=s32(q)&MASK; HILO1[0]=s32(a-q*b)&MASK
        elif f==0x1b:
            a=R[rs]&0xffffffff; b=R[rt]&0xffffffff
            if b: HILO1[1]=s32(a//b)&MASK; HILO1[0]=s32(a%b)&MASK
        elif f==0x10: R[rd]=HILO1[0]   # mfhi1
        elif f==0x11: HILO1[0]=R[rs]   # mthi1
        elif f==0x12: R[rd]=HILO1[1]   # mflo1
        elif f==0x13: HILO1[1]=R[rs]   # mtlo1
        elif f==0x00:  # madd
            acc=((HILO[0]&0xffffffff)<<32)|(HILO[1]&0xffffffff); pr=acc+s32(R[rs])*s32(R[rt])
            HILO[1]=s32(pr&0xffffffff)&MASK; HILO[0]=s32((pr>>32)&0xffffffff)&MASK; R[rd]=HILO[1] if rd else R[rd]
        elif f==0x01:  # maddu
            acc=((HILO[0]&0xffffffff)<<32)|(HILO[1]&0xffffffff); pr=acc+(R[rs]&0xffffffff)*(R[rt]&0xffffffff)
            HILO[1]=s32(pr&0xffffffff)&MASK; HILO[0]=s32((pr>>32)&0xffffffff)&MASK; R[rd]=HILO[1] if rd else R[rd]
        elif f==0x20:  # madd1
            acc=((HILO1[0]&0xffffffff)<<32)|(HILO1[1]&0xffffffff); pr=acc+s32(R[rs])*s32(R[rt])
            HILO1[1]=s32(pr&0xffffffff)&MASK; HILO1[0]=s32((pr>>32)&0xffffffff)&MASK; R[rd]=HILO1[1] if rd else R[rd]
        elif f==0x21:  # maddu1
            acc=((HILO1[0]&0xffffffff)<<32)|(HILO1[1]&0xffffffff); pr=acc+(R[rs]&0xffffffff)*(R[rt]&0xffffffff)
            HILO1[1]=s32(pr&0xffffffff)&MASK; HILO1[0]=s32((pr>>32)&0xffffffff)&MASK; R[rd]=HILO1[1] if rd else R[rd]
        else: UNK.add(('mmi',hex(f)))
    elif op==2: br=('J',(instr&0x3ffffff)<<2)
    elif op==3: R[31]=R[32]; br=('J',(instr&0x3ffffff)<<2)
    elif op==4: br=('c',simm<<2,R[rs]==R[rt],False)
    elif op==5: br=('c',simm<<2,R[rs]!=R[rt],False)
    elif op==6: br=('c',simm<<2,s32(R[rs])<=0,False)
    elif op==7: br=('c',simm<<2,s32(R[rs])>0,False)
    elif op==0x14: br=('c',simm<<2,R[rs]==R[rt],True)
    elif op==0x15: br=('c',simm<<2,R[rs]!=R[rt],True)
    elif op==0x16: br=('c',simm<<2,s32(R[rs])<=0,True)
    elif op==0x17: br=('c',simm<<2,s32(R[rs])>0,True)
    elif op in(0x08,0x09): R[rt]=s32(R[rs]+simm)&MASK
    elif op==0x0a: R[rt]=1 if s64(R[rs])<simm else 0
    elif op==0x0b: R[rt]=1 if (R[rs]&MASK)<(simm&MASK) else 0
    elif op==0x0c: R[rt]=R[rs]&imm
    elif op==0x0d: R[rt]=R[rs]|imm
    elif op==0x0e: R[rt]=R[rs]^imm
    elif op==0x0f: R[rt]=s32(imm<<16)&MASK
    elif op==0x19: R[rt]=s32(R[rs]+simm)&MASK
    elif op==0x20: R[rt]=s32((rb(R[rs]+simm,1)^0x80)-0x80)&MASK
    elif op==0x21: R[rt]=s32((rb(R[rs]+simm,2)^0x8000)-0x8000)&MASK
    elif op==0x23: R[rt]=s32(rb(R[rs]+simm,4))&MASK
    elif op==0x24: R[rt]=rb(R[rs]+simm,1)
    elif op==0x25: R[rt]=rb(R[rs]+simm,2)
    elif op==0x27: R[rt]=rb(R[rs]+simm,4)&MASK
    elif op==0x28: wb(R[rs]+simm,1,R[rt])
    elif op==0x29: wb(R[rs]+simm,2,R[rt])
    elif op==0x2b: wb(R[rs]+simm,4,R[rt])
    elif op==0x37: R[rt]=rb(R[rs]+simm,8)
    elif op==0x3f: wb(R[rs]+simm,8,R[rt])
    elif op==0x1e: R[rt]=rb(R[rs]+simm,8)
    elif op==0x1f: wb(R[rs]+simm,8,R[rt])
    elif op==0x22:  # LWL
        ad=(R[rs]+simm)&0xffffffff; a=ad&3; al=ad&~3; w=rb(al,4)
        sh=8*(3-a); R[rt]=s32(((w<<sh)&0xffffffff)|(R[rt]&((1<<sh)-1)))&MASK
    elif op==0x26:  # LWR
        ad=(R[rs]+simm)&0xffffffff; a=ad&3; al=ad&~3; w=rb(al,4)
        hi=(0xffffffff<<(8*(4-a)))&0xffffffff if a else 0
        R[rt]=s32((w>>(8*a))|(R[rt]&hi))&MASK
    elif op==0x2a:  # SWL
        ad=(R[rs]+simm)&0xffffffff; a=ad&3; al=ad&~3
        for i in range(a+1): wb(al+i,1,(R[rt]>>(8*(3-a+i)))&0xff)
    elif op==0x2e:  # SWR
        ad=(R[rs]+simm)&0xffffffff; a=ad&3
        for i in range(4-a): wb(ad+i,1,(R[rt]>>(8*i))&0xff)
    elif op==0x1a:  # LDL
        ad=(R[rs]+simm)&0xffffffff; a=ad&7; al=ad&~7; w=rb(al,8)
        sh=8*(7-a); R[rt]=(((w<<sh)&MASK)|(R[rt]&((1<<sh)-1)))&MASK
    elif op==0x1b:  # LDR
        ad=(R[rs]+simm)&0xffffffff; a=ad&7; al=ad&~7; w=rb(al,8)
        hi=(MASK<<(8*(8-a)))&MASK if a else 0
        R[rt]=((w>>(8*a))|(R[rt]&hi))&MASK
    elif op==0x2c:  # SDL
        ad=(R[rs]+simm)&0xffffffff; a=ad&7; al=ad&~7
        for i in range(a+1): wb(al+i,1,(R[rt]>>(8*(7-a+i)))&0xff)
    elif op==0x2d:  # SDR
        ad=(R[rs]+simm)&0xffffffff; a=ad&7
        for i in range(8-a): wb(ad+i,1,(R[rt]>>(8*i))&0xff)
    else: UNK.add(('op',hex(op)))
    reg[0]=0
    return br

FULLOPS=[]
KC=[]
LASTSCH=[None]
KS={'S1':None,'S2':None,'IV1':None,'IV2':None,'SH':None,'SHIFT':None}
PEND2=[None]
CURPC=[0]
SEEN2=set()
IVCAP={}
def run(entry,args,sp=0x2200000,ret=0x1000,maxins=80000000):
    global reg,HILO
    reg=[0]*33; HILO=[0,0]
    for i,v in enumerate(args): reg[4+i]=v&MASK
    reg[29]=sp; reg[31]=ret
    pc=entry&0xffffffff; n=0; HIST=[entry]
    while n<maxins:
        CURPC[0]=pc
        if pc==0x571bc:
            s3=reg[19]&MASK; s6=reg[22]&MASK; s4=reg[20]
            if 0x1800000<=s6<0x1860000:
                visit=2 if s6 in SEEN2 else 1
                if visit==1: SEEN2.add(s6)
                base=rb(s4+4,4)
                PEND2[0]=(visit,(s3-0x1800000),(s6-0x1800000),bytes(mem[pa(base):pa(base)+16]).hex())
        if pc==0x5720c and PEND2[0] is not None:
            FULLOPS.append(PEND2[0]); _o=PEND2[0]; PEND2[0]=None
            # keyset capture: schedule active for this sweep op is LASTSCH[0]
            if _o[1]==_o[2]:           # in-place => sweep1
                if KS['S1'] is None and LASTSCH[0] is not None:
                    KS['S1']=LASTSCH[0]; KS['IV1']=_o[3]
            else:                      # shifted => sweep2
                if KS['S2'] is None and LASTSCH[0] is not None:
                    KS['S2']=LASTSCH[0]; KS['IV2']=_o[3]; KS['SH']=_o[1]-_o[2]
        if pc==ret: return 'returned',n
        if pc==0x33168:   # native DES-CBC key-record decrypt (key=param2/keyB, iv=param4/keyC)
            dptr=pa(reg[4]); kB=pa(reg[5]); optr=pa(reg[6]); kC=pa(reg[7]); ln=reg[8]&0xffffffff
            nb=(ln*8) if ln*8>=8 else 8
            data=bytes(mem[dptr:dptr+nb]); key=bytes(mem[kB:kB+8]); iv=bytes(mem[kC:kC+8])
            out=_pydes_cbc(data,key,iv)
            mem[optr:optr+len(out)]=out
            pc=reg[31]&0xffffffff; continue
        if pc==0x62b90:   # native RSA public-op on 128-byte block
            inp=pa(reg[4]); keyst=pa(reg[6]); klen=reg[7]&0xffffffff
            outp=pa(reg[8]); outlp=reg[10]&0xffffffff
            der=bytes(mem[keyst:keyst+klen])
            N,E=parse_rsa_pub(der)
            if N:
                c=int.from_bytes(mem[inp:inp+0x80],'big')
                m=pow(c,E,N)
                mb=m.to_bytes(0x80,'big')
                # strip PKCS#1 v1.5 (block type 01): 00 01 FF..FF 00 || data
                data=mb
                if mb[0]==0 and mb[1]==1:
                    j=2
                    while j<len(mb) and mb[j]==0xff: j+=1
                    if j<len(mb) and mb[j]==0: j+=1
                    data=mb[j:]
                mem[outp:outp+len(data)]=data
                if outlp: wb(outlp,4,len(data))
                reg[2]=0
            else:
                reg[2]=MASK
            pc=reg[31]&0xffffffff; continue
        if pc==0x306a0:   # console-ID read: write 8-byte iLinkID to a0, return success
            dst=pa(reg[4])
            mem[dst:dst+8]=ILINKID
            reg[2]=1; pc=reg[31]&0xffffffff; continue
        if pc==0x30838:   # second console-read
            dst=pa(reg[4])
            mem[dst:dst+8]=ILINKID2
            reg[2]=1; pc=reg[31]&0xffffffff; continue
        if pc in SF:
            reg[2]=softfloat(pc)&MASK; pc=reg[31]&0xffffffff; continue
        instr=rb(pc,4)
        if pc==0x59e50:
            _p=pa((reg[4]+0xc)&0xffffffff); _sch=bytes(mem[_p:_p+176]); KC.append(_sch)
            LASTSCH[0]=[struct.unpack_from("<I",_sch,4*_k)[0] for _k in range(44)]
        op=instr>>26
        if op in(2,3) and ((instr&0x3ffffff)<<2)==0:
            nm=import_at(pc)
            if nm is not None:
                ds=rb(pc+4,4); reg[32]=(pc+8)&0xffffffff; execute(ds,pc+4); n+=1
                rv=imp(nm,pc); reg[2]=rv&MASK
                pc=(pc+8)&0xffffffff if op==3 else (reg[31]&0xffffffff)   # jal=call, j=tailcall->ra
                continue
            if op==3:   # non-import jal 0: skip
                missed[('nojump@%x'%pc)]+=1
                ds=rb(pc+4,4); reg[32]=(pc+8)&0xffffffff; execute(ds,pc+4); n+=1
                pc=(pc+8)&0xffffffff; continue
        if pc==0:
            print("PC==0 reached. hist(call targets)=%s"%([hex(x) for x in HIST[-14:]]))
            return 'pc0@ret',n
        reg[32]=(pc+8)&0xffffffff
        br=execute(instr,pc); n+=1
        if br is None: pc=(pc+4)&0xffffffff; continue
        k=br[0]
        if k=='J':
            tgt=((pc&0xf0000000)|br[1])&0xffffffff
            ds=rb(pc+4,4); reg[32]=(pc+8)&0xffffffff; execute(ds,pc+4); n+=1; pc=tgt; HIST.append(tgt); continue
        if k=='j':
            tgt=br[1]
            if tgt==0:
                print("JR/JALR->0 at pc=0x%x  instr=0x%08x  ra=0x%x  hist=%s"%(pc,instr,reg[31]&0xffffffff,[hex(x) for x in HIST[-12:]]))
                return 'pc0@ret',n
            ds=rb(pc+4,4); reg[32]=(pc+8)&0xffffffff; execute(ds,pc+4); n+=1; pc=tgt; HIST.append(tgt); continue
        _,off,taken,likely=br
        if taken:
            tgt=(pc+4+off)&0xffffffff
            ds=rb(pc+4,4); reg[32]=(pc+8)&0xffffffff; execute(ds,pc+4); n+=1; pc=tgt; continue
        pc=(pc+8)&0xffffffff if likely else (pc+4)&0xffffffff
    return 'maxins',n

# ------------------------- BYOK driver -------------------------
ENCFILE=os.environ["ENCFILE"]
MODULE=os.environ.get("MODULE","module")
KEYSETOUT=os.environ.get("KEYSETOUT","")   # JSON keyset out (optional)
CONTENTOUT=os.environ.get("CONTENTOUT","") # decrypted pre-inflate content out (optional)
RELOUT=os.environ.get("RELOUT","")         # inflated .REL/.AUT payload out (optional)
enc=open(ENCFILE,"rb").read()
IN=0x1800000; mem[IN:IN+len(enc)-8]=enc[8:]; inlen=len(enc)-8
run(0x100,[])                 # VIDnasInit
run(0x2dfb8,[])               # InstInit
outp=0x1700000
run(0x2dfd0,[inlen,IN,outp|8])# Length -> declen at outp+8
declen=rb(outp+8,4)
OUTBUF=0x4000000; mem[OUTBUF:OUTBUF+0x100000]=bytes(0x100000)
run(0x2e7e0,[OUTBUF,declen,IN],maxins=1500000000)   # ExtractData (decrypt in place at IN)
content=bytes(mem[IN:IN+declen])
import zlib as _zlib
ok=False; rel=b""
try:
    rel=_zlib.decompress(content[4:]); ok=rel[:4]==b"SNR1"
except Exception as e:
    sys.stderr.write("inflate error: %s\n"%e)
# finalize keyset (SHIFT defaults to 0 if no relocation memcpy seen)
if KS['SHIFT'] is None: KS['SHIFT']=0
ks_out={"module":MODULE,"SH":KS['SH'],"SHIFT":KS['SHIFT'],"DECLEN":declen,
        "IV2":KS['IV2'],"IV1":KS['IV1'],
        "S1":["%08x"%x for x in KS['S1']] if KS['S1'] else None,
        "S2":["%08x"%x for x in KS['S2']] if KS['S2'] else None}
if CONTENTOUT: open(CONTENTOUT,"wb").write(content)
if RELOUT and ok: open(RELOUT,"wb").write(rel)
if KEYSETOUT: json.dump(ks_out,open(KEYSETOUT,"w"),indent=1)
print(json.dumps({"module":MODULE,"declen":declen,"SH":KS['SH'],"SHIFT":KS['SHIFT'],
                  "inflate_ok":ok,"magic":rel[:4].decode('latin1','replace') if rel else None,
                  "keyset_complete":bool(KS['S1'] and KS['S2'] and KS['SH'] is not None and KS['IV2'])}))
