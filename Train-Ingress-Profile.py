#Train a data-only ingress profile from an explicitly reviewed development CSV
import argparse
from pathlib import Path
from tots.ingress_screen import train

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--training-csv',required=True,type=Path)
    p.add_argument('--pattern',action='append',required=True,help='Reviewed literal screening pattern; repeatable')
    p.add_argument('--threshold',type=float,default=.5)
    p.add_argument('--balanced',action='store_true',help='Opt in to inverse-frequency class weights')
    p.add_argument('--out',required=True,type=Path)
    p.add_argument('--confirm-development-only',action='store_true',required=True)
    a=p.parse_args()
    profile=train(a.training_csv,a.pattern,a.threshold,class_weight='balanced' if a.balanced else None)
    with a.out.open('xb') as f: f.write(profile.raw)
    print('Frozen profile:',profile.identity['sha256'])
if __name__=='__main__': main()
