import json,sys
def walk(s,out,path=''):
    for su in s.get('suites',[]):
        walk(su,out,path)
    for sp in s.get('specs',[]):
        for t in sp['tests']:
            st=[r['status'] for r in t['results']]
            out[(s.get('file',''),sp['title'])]=(t['status'],st)
def load(p):
    d=json.load(open(p,encoding='utf-8')); out={}
    for s in d['suites']: walk(s,out)
    return d['stats'],out
a_s,a=load(sys.argv[1]); b_s,b=load(sys.argv[2])
print(a_s);print(b_s)
print('same keys',set(a)==set(b), len(a))
for k in sorted(a):
    if a[k][0]!=b[k][0]: print('DIFF',k,a[k],b[k])
print('before unexpected',sorted(k[1] for k in a if a[k][0]=='unexpected'))
print('after unexpected',sorted(k[1] for k in b if b[k][0]=='unexpected'))
