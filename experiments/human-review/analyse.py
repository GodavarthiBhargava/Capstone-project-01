"""Analysis fixed in plan.md. Run: python experiments/human-review/analyse.py
Reads answers.csv (three student authors, no names) and writes results.json. Policies are in the production setting."""
import csv, json, random
from collections import Counter
from math import comb, sqrt
from pathlib import Path
HERE=Path(__file__).resolve().parent
def alpha(rows):
    rows=[[v for v in r if v is not None] for r in rows]; rows=[r for r in rows if len(r)>1]
    n=sum(map(len,rows)); 
    if not n: return None
    from collections import Counter
    tot=Counter(v for r in rows for v in r)
    Do=sum((len(r)**2-sum(c*c for c in Counter(r).values()))/(len(r)-1) for r in rows)/n
    De=(n*n-sum(c*c for c in tot.values()))/(n*(n-1))
    return None if De==0 else 1-Do/De
def boot(rows,B=5000):
    rng=random.Random(20261231); v=sorted(a for a in (alpha([rng.choice(rows) for _ in rows]) for _ in range(B)) if a is not None)
    return [v[int(.025*len(v))],v[int(.975*len(v))]] if v else None
def wilson(k,n,z=1.959964):
    if not n: return None
    p=k/n; d=1+z*z/n; c=p+z*z/2/n; h=z*sqrt(p*(1-p)/n+z*z/4/n/n); return [round((c-h)/d,3),round((c+h)/d,3)]
def mcn(a,b): n=a+b; return 1.0 if n==0 else min(1.0,2*sum(comb(n,k) for k in range(min(a,b)+1))/2**n)
def compare(R,P,issues):
    H={};ties=0
    for i in issues:
        v=[r['ans'][i][0] for r in R if r['ans'][i][0]]; b=v.count('BLOCK')
        if not v or 2*b==len(v): ties+=1
        else: H[i]=2*b>len(v)
    out={'issues':len(H),'ties_left_out':ties,'human_BLOCK':sum(H.values()),'policies':{}}
    ok={p:{i for i in H if P[i][p]==H[i]} for p in('label','cvss','cve','risk_v1','risk','combined')}
    for p,s in ok.items(): out['policies'][p]=dict(match=len(s),ci=wilson(len(s),len(H)),blocked_but_people_release=sum(P[i][p] and not H[i] for i in H),released_but_people_block=sum(H[i] and not P[i][p] for i in H))
    t=[(p,len(ok['combined']-ok[p]),len(ok[p]-ok['combined'])) for p in ok if p!='combined']; t=[(p,a,b,mcn(a,b)) for p,a,b in t]
    run=0;adj={}
    for k,(p,a,b,q) in enumerate(sorted(t,key=lambda x:x[3])): run=max(run,min(1,q*(len(t)-k))); adj[p]=round(run,4)
    out['combined_vs']={p:dict(only_combined=a,only_other=b,p=round(q,4),holm=adj[p]) for p,a,b,q in t}; return out
if __name__=='__main__':
    rows=list(csv.DictReader(open(HERE/'answers.csv',encoding='utf-8')))
    I=[r['issue'] for r in rows]; P={r['issue']:{k[7:]:r[k]=='1' for k in r if k.startswith('policy_')} for r in rows}
    R=[{'ans':{r['issue']:(r[c] or None,) for r in rows}} for c in ('reviewer_1','reviewer_2','reviewer_3')]
    three=[[r['ans'][i][0] for r in R] for i in I]; two=[[None if v is None else v=='BLOCK' for v in x] for x in three]
    out={'alpha_three_classes':[alpha(three),boot(three)],'alpha_block_or_not':[alpha(two),boot(two)],'all_same_answer':sum(len(set(x))==1 for x in three),'all_same_block_or_not':sum(len(set(x))==1 for x in two),'majority_vs_policies':compare(R,P,I)}
    (HERE/'results.json').write_text(json.dumps(out,indent=1)+'\n',encoding='utf-8'); print(json.dumps(out,indent=1))
