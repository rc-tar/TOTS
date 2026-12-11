#Index local original exports in the named contribution folders, without model calls
from pathlib import Path
from tots.source_index import SOURCES,index_sources,discover_source_files
ROOT=Path(__file__).resolve().parent

def main():
    blocked=False
    for source in SOURCES:
        folder=ROOT/'contributions'/source
        folder.mkdir(parents=True,exist_ok=True)
        out=folder/'corpus.csv'
        if out.exists():
            print(f'{source}: existing corpus.csv retained; no changes.');continue
        try:
            paths=discover_source_files(source,folder)
            if not paths:
                print(f'{source}: no files. Place original case exports in {folder}.');continue
            result=index_sources(source,paths,out)
            print(f'{source}: {result["indexed"]} records indexed; review {out}')
        except (ValueError,OSError,TypeError,UnicodeError) as e:
            blocked=True
            print(f'{source}: blocked: {e}')
    print('Run Run-Corpus-Preflight.cmd for metadata review, then plan an explicit selection. No model calls made.')

    return 2 if blocked else 0

if __name__=='__main__':raise SystemExit(main())
