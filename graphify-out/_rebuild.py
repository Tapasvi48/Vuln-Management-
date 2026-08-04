import json
from pathlib import Path
from graphify.detect import detect
from graphify.extract import collect_files, extract


def main():
    # detect + filter to app scope
    result = detect(Path('.'))
    root = Path(result.get('scan_root', '.')).resolve()
    keep = {'backend', 'frontend', 'docs', 'designs'}

    def firstpart(f):
        p = Path(f).resolve()
        try:
            rel = p.relative_to(root)
        except Exception:
            return None
        return rel.parts[0] if len(rel.parts) > 1 else '(root)'

    newfiles = {}
    tot = 0
    for cat, lst in result['files'].items():
        kept = [f for f in lst if firstpart(f) in keep]
        newfiles[cat] = kept
        tot += len(kept)
    result['files'] = newfiles
    result['total_files'] = tot
    Path('graphify-out/.graphify_detect.json').write_text(json.dumps(result, ensure_ascii=False), encoding='utf-8')
    print('detect: {} files'.format(tot))

    # AST
    code_files = []
    for f in newfiles.get('code', []):
        code_files.extend(collect_files(Path(f)) if Path(f).is_dir() else [Path(f)])
    ast = extract(code_files, cache_root=Path('.')) if code_files else {'nodes': [], 'edges': [], 'input_tokens': 0, 'output_tokens': 0}
    print('AST: {} nodes, {} edges'.format(len(ast['nodes']), len(ast['edges'])))

    # Part C: merge AST + existing semantic
    sem = json.loads(Path('graphify-out/.graphify_semantic.json').read_text(encoding='utf-8'))
    seen = {n['id'] for n in ast['nodes']}
    mn = list(ast['nodes'])
    for n in sem['nodes']:
        if n['id'] not in seen:
            mn.append(n); seen.add(n['id'])
    final = {'nodes': mn, 'edges': ast['edges'] + sem['edges'],
             'hyperedges': sem.get('hyperedges', []),
             'input_tokens': sem.get('input_tokens', 0), 'output_tokens': sem.get('output_tokens', 0)}
    Path('graphify-out/.graphify_extract.json').write_text(json.dumps(final, indent=2, ensure_ascii=False), encoding='utf-8')
    print('Final extract: {} nodes, {} edges ({} AST + {} semantic)'.format(len(mn), len(final['edges']), len(ast['nodes']), len(sem['nodes'])))


if __name__ == '__main__':
    main()
