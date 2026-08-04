import json, glob
from pathlib import Path
from graphify.cache import save_semantic_cache

SPEC = r'C:\Users\b0330610\.claude\skills\graphify\references\extraction-spec.md'

# B3: merge chunk files
chunks = sorted(glob.glob('graphify-out/.graphify_chunk_*.json'))
all_nodes, all_edges, all_hyper = [], [], []
for c in chunks:
    d = json.loads(Path(c).read_text(encoding='utf-8'))
    all_nodes += d.get('nodes', [])
    all_edges += d.get('edges', [])
    all_hyper += d.get('hyperedges', [])
new = {'nodes': all_nodes, 'edges': all_edges, 'hyperedges': all_hyper,
       'input_tokens': 55000, 'output_tokens': 3000}
Path('graphify-out/.graphify_semantic_new.json').write_text(json.dumps(new, indent=2, ensure_ascii=False), encoding='utf-8')
print('Merged {} chunks: {} nodes'.format(len(chunks), len(all_nodes)))

# save to cache
uncached = [l for l in Path('graphify-out/.graphify_uncached.txt').read_text(encoding='utf-8').splitlines() if l]
saved = save_semantic_cache(all_nodes, all_edges, all_hyper, root='.', allowed_source_files=uncached, prompt_file=SPEC)
print('Cached {} files'.format(saved))

# merge cached + new
cached = json.loads(Path('graphify-out/.graphify_cached.json').read_text(encoding='utf-8')) if Path('graphify-out/.graphify_cached.json').exists() else {'nodes': [], 'edges': [], 'hyperedges': []}
m_nodes = cached['nodes'] + all_nodes
m_edges = cached['edges'] + all_edges
m_hyper = cached.get('hyperedges', []) + all_hyper
seen = set(); deduped = []
for n in m_nodes:
    if n['id'] not in seen:
        seen.add(n['id']); deduped.append(n)
merged = {'nodes': deduped, 'edges': m_edges, 'hyperedges': m_hyper,
          'input_tokens': new['input_tokens'], 'output_tokens': new['output_tokens']}
Path('graphify-out/.graphify_semantic.json').write_text(json.dumps(merged, indent=2, ensure_ascii=False), encoding='utf-8')
print('Semantic: {} nodes ({} cached + {} new)'.format(len(deduped), len(cached['nodes']), len(all_nodes)))

# Part C: merge AST + semantic
ast = json.loads(Path('graphify-out/.graphify_ast.json').read_text(encoding='utf-8'))
sem = merged
seen2 = {n['id'] for n in ast['nodes']}
mn = list(ast['nodes'])
for n in sem['nodes']:
    if n['id'] not in seen2:
        mn.append(n); seen2.add(n['id'])
final = {'nodes': mn, 'edges': ast['edges'] + sem['edges'],
         'hyperedges': sem.get('hyperedges', []),
         'input_tokens': sem.get('input_tokens', 0), 'output_tokens': sem.get('output_tokens', 0)}
Path('graphify-out/.graphify_extract.json').write_text(json.dumps(final, indent=2, ensure_ascii=False), encoding='utf-8')
print('Final: {} nodes, {} edges ({} AST + {} semantic)'.format(len(mn), len(final['edges']), len(ast['nodes']), len(sem['nodes'])))
