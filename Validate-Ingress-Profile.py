#Validate fixed screening settings by leave-one-development-family-out folds
import argparse,json
from pathlib import Path
from tots.ingress_validation import validate

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--reviewed-csv',type=Path,required=True)
    p.add_argument('--pattern',action='append',required=True)
    p.add_argument('--threshold',type=float,default=.5)
    p.add_argument('--balanced',action='store_true',help='Opt in to inverse-frequency class weights')
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--confirm-development-only',action='store_true',required=True)
    a=p.parse_args(); result=validate(a.reviewed_csv,a.pattern,a.threshold,class_weight='balanced' if a.balanced else None)
    with a.out.open('x',encoding='utf-8') as f: json.dump(result,f,indent=2,ensure_ascii=False,allow_nan=False)
    print('Validated:',result['evaluated'],'Unscored:',result['unscored'])
    for warning in result['warnings']: print('Warning:',warning)
if __name__=='__main__': main()
