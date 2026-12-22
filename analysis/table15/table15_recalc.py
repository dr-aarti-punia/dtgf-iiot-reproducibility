import sys,json,statistics as st,csv
sys.path.insert(0,sys.argv[1])
from pathlib import Path
from dtgf_exp import oracle, scenarios
from dtgf_exp.calibration import _metrics
from dtgf_exp.models import simulate_dtgf
from dtgf_exp.config import LEVELS
sc=[s for s in scenarios.load(None) if s['label'] in('malicious','benign')]
base=oracle.Params()
P={'Standard':(.2,.35,.25,.2),'Behavior-heavy':(.15,.5,.2,.15),'Context-heavy':(.15,.25,.45,.15),'History-heavy':(.15,.25,.15,.45),
   'file: context_heavy':(.15,.2,.5,.15)}
ref=None;out=[]
for n,w in P.items():
  kw=dict(w_identity=w[0],w_behavioral=w[1],w_contextual=w[2],w_historical=w[3])
  p=oracle.Params(**{**base.as_dict(),**kw}); m=_metrics(sc,p,ref)
  if ref is None: ref={k:{'final':v} for k,v in m['_levels'].items()}; m['authorization_flips_vs_deployed']=0
  q=oracle.Params(**{**p.as_dict(),'gates':False,'onboarding_gate':False}); mq=_metrics(sc,q)
  T={s['id']:simulate_dtgf(s,p)['trace'][-1][1] for s in sc}
  row=dict(config=n,**{k:v for k,v in m.items() if k!='_levels'},T_mean_mal=st.mean(T[s['id']] for s in sc if s['label']=='malicious'),T_mean_ben=st.mean(T[s['id']] for s in sc if s['label']=='benign'),Tmin=min(T.values()),Tmax=max(T.values()),
    ungated_recall=mq['recall'],ungated_fpr=mq['fpr'],ungated_missed=[k for k,v in mq['_levels'].items() if k.startswith('ATK') and v=='FULL_ACCESS'],ungated_false=[k for k,v in mq['_levels'].items() if k.startswith('BEN') and v!='FULL_ACCESS'],T=T,levels=m['_levels'],ungated_levels=mq['_levels'])
  out.append(row); print(json.dumps(row))
Path(sys.argv[2]).write_text(json.dumps(out,indent=1))
