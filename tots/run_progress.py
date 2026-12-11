#Atomic checkpoint progress telemetry
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
import json
import os
import tempfile


class Progress:
    def __init__(self, out, planned, saved, warmup_required, warmup_saved):
        if not 0 <= saved <= planned:
            raise ValueError('Invalid checkpoint progress count')
        self.path = Path(out)/'run-progress.json'
        self.planned = planned
        self.initial = self.saved = saved
        self.warmup_required = warmup_required
        self.warmup_saved = warmup_saved
        self.started = perf_counter()

    def start_measurement(self):
        self.started = perf_counter()

    def publish(self, status):
        elapsed = max(0., perf_counter()-self.started)
        new = self.saved-self.initial
        remaining = self.planned-self.saved
        estimate = round(elapsed/new*remaining, 1) if new and remaining else (0 if not remaining else None)
        data = dict(status=status, planned_measured_episodes=self.planned,
                    saved_measured_episodes=self.saved, remaining_measured_episodes=remaining,
                    saved_at_invocation_start=self.initial, newly_saved_measured_episodes=new,
                    warmup_required=self.warmup_required, warmup_saved=self.warmup_saved,
                    estimated_remaining_seconds=estimate,
                    updated_utc=datetime.now(timezone.utc).isoformat(),
                    note='Checkpoint progress only. Source integrity, final report completion and score validity must be checked separately. ETA uses the current invocation only.')
        with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=self.path.parent,prefix='.progress-',delete=False) as f:
            tmp=Path(f.name)
            try:
                json.dump(data,f,indent=2,allow_nan=False)
                f.write('\n');f.flush();os.fsync(f.fileno())
            except BaseException:
                f.close();tmp.unlink(missing_ok=True);raise
        try:
            os.replace(tmp,self.path)
        finally:
            tmp.unlink(missing_ok=True)
        return data
