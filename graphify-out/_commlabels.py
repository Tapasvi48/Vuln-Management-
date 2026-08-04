import json
from pathlib import Path
from collections import Counter

analysis = json.loads(Path('graphify-out/.graphify_analysis.json').read_text(encoding='utf-8'))
graph = json.loads(Path('graphify-out/graph.json').read_text(encoding='utf-8'))
communities = analysis['communities']  # {cid: [node_ids]}
cohesion = analysis['cohesion']

# map node id -> label
idlabel = {}
for n in graph['nodes']:
    idlabel[n['id']] = n.get('label', n['id'])

# invert: cid -> members
from collections import defaultdict
members = defaultdict(list)
for cid, ids in communities.items():
    for nid in (ids if isinstance(ids, list) else []):
        members[cid].append(nid)

# if communities maps node->cid instead
if not members:
    for nid, cid in communities.items():
        members[str(cid)].append(nid)

rows = []
for cid, ids in members.items():
    labs = [idlabel.get(i, i) for i in ids]
    rows.append((len(ids), cid, labs[:8]))
rows.sort(reverse=True)
for size, cid, labs in rows:
    print('CID', cid, 'size', size, 'coh', round(cohesion.get(cid, 0), 2))
    print('   ', ' | '.join(labs))
