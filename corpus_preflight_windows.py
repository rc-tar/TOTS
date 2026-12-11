#Stage local contribution indexes for metadata review without model inference
import shutil, subprocess, sys
from datetime import datetime
from pathlib import Path
root=Path(__file__).resolve().parent
folder=root/'contributions'
folder.mkdir(exist_ok=True)
inputs=sorted(set([*folder.glob('*.csv'), *folder.rglob('corpus.csv')]))
if not inputs: sys.exit('No corpus indexes found. Run the source or native indexer first.')
out=root/('corpus-preflight-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
subprocess.run([sys.executable,'-m','tots','import-corpus',*map(str,inputs),'--out',str(out)],cwd=root,check=True)
print('Preflight ZIP:',shutil.make_archive(str(out),'zip',root_dir=root,base_dir=out.name))
