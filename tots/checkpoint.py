#Transactional local episode checkpoints -- Resumes only an identical run plan
import json
import sqlite3
from contextlib import contextmanager


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(',', ':'))


@contextmanager
def open_checkpoint(out, manifest):
    # Separate lock DB prevents concurrent model runs and process exit releases the lock
    lock = sqlite3.connect(out/'run.lock.sqlite3', timeout=0)
    db = None
    try:
        try:
            lock.execute('BEGIN EXCLUSIVE')
        except sqlite3.OperationalError as e:
            raise ValueError('Another process is using this run directory') from e
        db = sqlite3.connect(out/'checkpoint.sqlite3')
        db.execute('PRAGMA synchronous=FULL')
        with db:
            db.execute('CREATE TABLE IF NOT EXISTS manifest (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS episodes (case_id TEXT NOT NULL, rep INTEGER NOT NULL, config TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(case_id,rep,config))')
            old = db.execute('SELECT payload FROM manifest WHERE id=1').fetchone()
            if old is None:
                db.execute('INSERT INTO manifest VALUES(1,?)', (encode(manifest),))
            elif old[0] != encode(manifest):
                raise ValueError('Resume rejected: corpus, code, model, options or run plan changed')
        yield db
    finally:
        if db is not None: db.close()
        lock.close()


def read_episodes(db):
    return {(cid, rep, cfg): json.loads(payload) for cid,rep,cfg,payload in db.execute('SELECT case_id,rep,config,payload FROM episodes')}


def save_episode(db, key, row, trace):
    if (row['case'],row['rep'],row['config']) != key or (trace['case'],trace['rep'],trace['config']) != key:
        raise ValueError('Checkpoint episode identity mismatch')
    with db:
        db.execute('INSERT INTO episodes VALUES(?,?,?,?)', (*key,encode([row,trace])))
