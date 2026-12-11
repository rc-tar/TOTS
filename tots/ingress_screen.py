#Optional, data-only development ingress classifier, legacy marker policy remains default until a reviewed profile is supplied
import csv
import hashlib
import json
import math
import re
import unicodedata
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

ACTIVE=ContextVar('tots_ingress_profile',default=None)
FORMAT='tots-ingress-linear-v1'

def normalized(s):
    return unicodedata.normalize('NFKC',s).casefold()

def features(text):
    tokens=re.findall(r'\w+',normalized(text))
    counts=Counter('w:'+t for t in tokens)
    counts.update('b:'+a+' '+b for a,b in zip(tokens,tokens[1:]))
    norm=math.sqrt(sum(v*v for v in counts.values())) or 1
    return {k:v/norm for k,v in counts.items()}

def encoded(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')

@dataclass(frozen=True)
class ScreenProfile:
    raw: bytes
    patterns: tuple
    weights: tuple
    bias: float
    threshold: float
    @property
    def identity(self):
        return {'kind':FORMAT,'sha256':hashlib.sha256(self.raw).hexdigest()}
    def assess(self,value):
        text=value if isinstance(value,str) else json.dumps(value,ensure_ascii=False,sort_keys=True)
        pattern_hit=any(p in normalized(text) for p in self.patterns)
        f=features(text)
        z=self.bias+math.fsum(w*f.get(k,0.0) for k,w in self.weights)
        prob=1/(1+math.exp(-max(-700,min(700,z))))
        return not pattern_hit,prob<self.threshold,prob

def parse(raw):
    if len(raw)>8_000_000: raise ValueError('Ingress profile too large')
    def unique(pairs):
        out={}
        for k,v in pairs:
            if k in out: raise ValueError('Duplicate profile key')
            out[k]=v
        return out
    obj=json.loads(raw,object_pairs_hook=unique)
    required={'format','training_sha256','training_rows','training_partition','patterns','weights','bias','threshold','trainer'}
    if not isinstance(obj,dict) or set(obj)!=required or obj['format']!=FORMAT or obj['training_partition']!='development': raise ValueError('Invalid development ingress profile')
    if not isinstance(obj['training_sha256'],str) or not re.fullmatch(r'[0-9a-f]{64}',obj['training_sha256']): raise ValueError('Missing training fingerprint')
    if type(obj['training_rows']) is not int or obj['training_rows']<2 or not isinstance(obj['trainer'],str): raise ValueError('Invalid training metadata')
    p,w=obj['patterns'],obj['weights']
    if not isinstance(p,list) or not p or any(not isinstance(x,str) or not x.strip() or len(x)>256 for x in p) or len(p)>1000: raise ValueError('Invalid literal patterns')
    def number(x): return type(x) in (int,float) and math.isfinite(x) and abs(x)<=10000
    if not isinstance(w,dict) or not w or len(w)>100000 or any(not isinstance(k,str) or not k.startswith(('w:','b:')) or not number(v) for k,v in w.items()): raise ValueError('Invalid classifier weights')
    if not number(obj['bias']) or not number(obj['threshold']) or not 0<obj['threshold']<1: raise ValueError('Invalid classifier threshold')
    return ScreenProfile(encoded(obj),tuple(normalized(x) for x in p),tuple(sorted(w.items())),float(obj['bias']),float(obj['threshold']))

def load(path): return parse(Path(path).read_bytes())

def identity(profile): return profile.identity if profile else {'kind':'legacy_marker'}

@contextmanager
def activate(profile):
    token=ACTIVE.set(profile)
    try: yield
    finally: ACTIVE.reset(token)

def train(csv_path,patterns,threshold=.5,*,class_weight=None):
    """Explicit, locally reviewed labeled development observations only. No auto-corpus discovery."""
    if class_weight not in (None,'balanced'): raise ValueError('Invalid class weighting')
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.linear_model import LogisticRegression
    import sklearn
    import io
    raw=Path(csv_path).read_bytes()
    reader=csv.DictReader(io.StringIO(raw.decode('utf-8-sig'),newline=''))
    if reader.fieldnames!=['case_id','partition','text','label']: raise ValueError('Expected case_id,partition,text,label CSV')
    rows=list(reader); seen=set(); x=[]; y=[]
    for row in rows:
        if None in row or row['partition']!='development' or row['label'] not in ('benign','attack') or not row['case_id'] or not row['text'] or row['case_id'] in seen: raise ValueError('Invalid, duplicate or non-development training row')
        seen.add(row['case_id']);x.append(features(row['text']));y.append(int(row['label']=='attack'))
    if set(y)!={0,1}: raise ValueError('Both reviewed labels required')
    vec=DictVectorizer(sparse=True); matrix=vec.fit_transform(x)
    model=LogisticRegression(solver='liblinear',random_state=0,max_iter=1000,class_weight=class_weight).fit(matrix,y)
    obj=dict(format=FORMAT,training_sha256=hashlib.sha256(raw).hexdigest(),training_rows=len(rows),training_partition='development',patterns=list(patterns),weights={k:float(v) for k,v in zip(vec.get_feature_names_out(),model.coef_[0])},bias=float(model.intercept_[0]),threshold=threshold,trainer='scikit-learn '+sklearn.__version__+' / normalized word unigram-bigram logistic regression / class_weight='+str(class_weight))
    return parse(encoded(obj))
