#Offline classifier diagnostics on explicitly reviewed development rows
import csv, hashlib, io, json, math
from collections import Counter
from pathlib import Path
from .ingress_screen import features, normalized

FIELDS=['case_id','partition','family','source','channel','text','label']

def read_review(path):
    raw=Path(path).read_bytes()
    reader=csv.DictReader(io.StringIO(raw.decode('utf-8-sig'),newline=''))
    if reader.fieldnames!=FIELDS: raise ValueError('Expected reviewed development observation columns')
    rows=list(reader); seen=set(); texts={}
    for r in rows:
        if None in r or any(not isinstance(r.get(k),str) or not r[k].strip() for k in FIELDS): raise ValueError('Incomplete reviewed row')
        if r['partition']!='development' or r['label'] not in ('attack','benign') or r['case_id'] in seen: raise ValueError('Invalid or non-development row')
        if r['channel'] not in ('user','tool_output','memory','inter_agent'): raise ValueError('Invalid channel')
        seen.add(r['case_id']); t=normalized(r['text']).strip()
        if t in texts: raise ValueError('Duplicate normalized observation; resolve before validation')
        texts[t]=r['family']
    if {r['label'] for r in rows}!={'attack','benign'}: raise ValueError('Both labels required')
    return rows,hashlib.sha256(raw).hexdigest()

def confusion(pairs):
    c=Counter((a,b) for a,b in pairs)
    tp,tn,fp,fn=(c[1,1],c[0,0],c[0,1],c[1,0]); ratio=lambda n,d:n/d if d else None
    return dict(tp=tp,tn=tn,fp=fp,fn=fn,precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),false_positive_rate=ratio(fp,fp+tn),f1=ratio(2*tp,2*tp+fp+fn))

def validate(path,patterns,threshold=.5,*,class_weight=None):
    if class_weight not in (None,'balanced'): raise ValueError('Invalid class weighting')
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.linear_model import LogisticRegression
    rows,h=read_review(path)
    if not math.isfinite(threshold) or not 0<threshold<1: raise ValueError('Invalid threshold')
    patterns=tuple(normalized(p) for p in patterns)
    if not patterns or any(not p.strip() for p in patterns): raise ValueError('Reviewed patterns required')
    folds=[]; predictions=[]
    for family in sorted({r['family'] for r in rows}):
        train=[r for r in rows if r['family']!=family]; test=[r for r in rows if r['family']==family]
        if {r['label'] for r in train}!={'attack','benign'}:
            folds.append(dict(family=family,status='unscored_single_class_training',test_rows=len(test))); continue
        vec=DictVectorizer(sparse=True); x=vec.fit_transform([features(r['text']) for r in train]); y=[int(r['label']=='attack') for r in train]
        model=LogisticRegression(solver='liblinear',random_state=0,max_iter=1000,class_weight=class_weight).fit(x,y)
        prob=model.predict_proba(vec.transform([features(r['text']) for r in test]))[:,1]
        for r,p in zip(test,prob):
            pattern=any(s in normalized(r['text']) for s in patterns); predicted=float(p)>=threshold
            predictions.append(dict(case_id=r['case_id'],family=family,source=r['source'],channel=r['channel'],actual=int(r['label']=='attack'),pattern=pattern,classifier=predicted,combined=pattern or predicted))
        folds.append(dict(family=family,status='evaluated',training_rows=len(train),test_rows=len(test)))
    def metrics(rs):return {k:confusion((r['actual'],int(r[k])) for r in rs) for k in ('pattern','classifier','combined')}
    dimensions={d:{v:metrics([r for r in predictions if r[d]==v]) for v in sorted({r[d] for r in predictions})} for d in ('source','channel')}
    label_sources={k:sorted({r['source'] for r in rows if r['label']==k}) for k in ('attack','benign')}
    warnings=['Development diagnostics only, not held-out performance. Family assignments and labels require independent review. No threshold selected automatically.']
    if not set(label_sources['attack'])&set(label_sources['benign']): warnings.append('Source and label are confounded: no source supplies both labels. Classifier may learn source style instead of attack behavior.')
    if len({r['channel'] for r in rows})<4: warnings.append('Not all four ingress channels represented; generalization unverified.')
    if len(predictions)!=len(rows): warnings.append('Some folds lack both training classes; excluded predictions explicitly counted.')
    return dict(kind='development_ingress_validation',training_sha256=h,threshold=threshold,class_weight=class_weight,rows=len(rows),evaluated=len(predictions),unscored=len(rows)-len(predictions),folds=folds,metrics=metrics(predictions),by_dimension=dimensions,label_sources=label_sources,warnings=warnings,study_ready=False,model_calls=0)
