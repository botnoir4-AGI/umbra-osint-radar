#!/usr/bin/env python3
import json, os, platform, datetime as dt
print(json.dumps({
    'ok': True,
    'worker': 'umbra_gha_to_colab_pull',
    'host': platform.node(),
    'cpus': os.cpu_count(),
    'ts_utc': dt.datetime.now(dt.timezone.utc).isoformat()
}))
