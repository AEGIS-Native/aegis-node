#!/usr/bin/env python3
# licences.py [--check]: writes app/src/main/res/raw/licences.txt, the licences of everything inside the phone app that AEGIS Labs did not write.
# The worker's libraries come from cargo's own tree for Android; those of the six programs from programs.txt (they were built elsewhere); texts from the sources that cargo keeps. --check: fails when the file is not what this would write.
import glob,hashlib,os,re,subprocess,sys
H=os.path.expanduser('~/.cargo/registry/src/*/'); A=os.path.dirname(os.path.abspath(__file__))+'/../'; phone=True
tree=subprocess.run(['cargo','tree','--offline','--locked','--manifest-path',A+'../fixed-worker/Cargo.toml','--target','aarch64-linux-android','-e','normal,no-proc-macro','--prefix','none','-f','{p}|{l}'],capture_output=True,text=True,check=True).stdout
rows=set(re.sub(r' \(\*\)$','',l.strip()) for l in tree.splitlines()+open(A+'licences/programs.txt').read().splitlines()); rows={l for l in rows if '|' in l and '(/' not in l}
D=A+'../fixed-worker/slot/compare/'
out=['Libraries inside the programs of "Do three post-quantum cryptography programs give the same answer?"' if not phone else 'Open source inside AEGIS Node for Android','','AEGIS Labs did not write these libraries. Each belongs to its authors and is used under the licence that stands beside it. Where a library offers a choice, AEGIS Labs uses it under the Apache License 2.0, or under MIT where that is the only other one offered.','','The programs, by SHA-256:']
for f in sorted(glob.glob(D+'*.wasm')): out.append(hashlib.sha256(open(f,'rb').read()).hexdigest()+'  '+os.path.basename(f))
out+=['','Libraries:']; texts={}; miss=[]
for r in sorted(rows,key=str.lower):
    p,lic=r.split('|'); n,v=p.split()[:2]; v=v[1:]; d=glob.glob(H+n+'-'+v)
    fs=sorted(x for x in glob.glob(d[0]+'/*') if re.search(r'(licen[cs]e|copying|notice|copyright|unlicense)',os.path.basename(x),re.I) and os.path.isfile(x)) if d else []
    out.append(f'  {n} {v}: {lic}')
    if not fs:
        assert 'Apache-2.0' in lic,r+': ships no licence text and is not under Apache 2.0: find its text' # the words above the list say Apache
        c=open(d[0]+'/Cargo.toml').read() if d else ''; a=re.search(r'authors = \[(.*?)\]',c,re.S); a=', '.join(re.findall(r'"([^"<]+?)\s*(?:<[^"]*)?"',a.group(1))) if a else 'its authors'
        u=re.search(r'repository = "([^"]+)"',c); miss.append(f'{n} {v}, by {a}'+(f', {u.group(1)}' if u else ''))
    for x in fs:
        t=open(x,errors='replace').read().replace('\r\n','\n').strip(); k=re.sub(r'\s+',' ',t); texts.setdefault(k,(t,[]))[1].append(f'{n} {v} ({os.path.basename(x)})')
out+=['  Rust standard library: MIT OR Apache-2.0','  Kotlin standard library, by JetBrains and Kotlin contributors: Apache-2.0','  Inter, the typeface, by The Inter Project Authors: SIL Open Font License 1.1']
# Node.js and what our own build of it takes from Android's NDK (phone-tests-v1, PT-LICENCES); their texts lie in texts/.
node=[('Node.js 24.24.0 and all its parts','nodejs-24.24.0.txt','MIT and the licences in its text; changed by us and by the Termux project so that it runs on Android'),('cpufeatures, by The Android Open Source Project','ndk-cpufeatures.txt','BSD-2-Clause'),('libc++, by the LLVM Project','libcxx.txt','Apache-2.0 WITH LLVM-exception')]
out+=[f'  {who}: {lic}' for who,_,lic in node]
full=[t for t,_ in texts.values() if 'TERMS AND CONDITIONS FOR USE, REPRODUCTION' in t and 'END OF TERMS AND CONDITIONS' in t]; assert full
if miss: out+=['','These libraries ship without a licence file of their own; they are used under the Apache License 2.0, whose full text stands below:']+['  '+m for m in miss]
for t,who in sorted(texts.values(),key=lambda x:-len(x[1])): out+=['','='*78,'For: '+', '.join(who),'='*78,'',t]
out+=['','='*78,'For: Inter, the typeface','='*78,'',open(A+'app/INTER_FONT_LICENSE.txt').read().strip()]
for who,f,_ in node: out+=['','='*78,'For: '+who,'='*78,'',open(A+'licences/texts/'+f).read().strip()]
lock=hashlib.sha256(open(A+'../fixed-worker/Cargo.lock','rb').read()).hexdigest() # LicencesTest fails when the libraries changed and this was not run again
F=A+'app/src/main/res/raw/licences.txt'; new='\n'.join(out)+'\n'
if '--check' in sys.argv: sys.exit(0 if os.path.exists(F) and open(F).read()==new else 'licences.txt is not what the app is built from: run licences.py')
open(F,'w').write(new); open(A+'licences/made-from.txt','w').write(lock+'\n'); print(len(rows),'libraries',len(texts),'texts; without a text of their own:',miss)
