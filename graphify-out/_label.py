import json
from pathlib import Path
from graphify.build import build_from_json
from graphify.analyze import god_nodes, surprising_connections, suggest_questions
from graphify.report import generate

extraction = json.loads(Path('graphify-out/.graphify_extract.json').read_text(encoding='utf-8'))
detection = json.loads(Path('graphify-out/.graphify_detect.json').read_text(encoding='utf-8'))
analysis = json.loads(Path('graphify-out/.graphify_analysis.json').read_text(encoding='utf-8'))

G = build_from_json(extraction, root='.', directed=False)
communities = {int(k): v for k, v in analysis['communities'].items()}
cohesion = {int(k): v for k, v in analysis['cohesion'].items()}
tokens = {'input': extraction.get('input_tokens', 0), 'output': extraction.get('output_tokens', 0)}

labels = {
    0: 'Dashboard Aggregation API', 1: 'Exploit Intel Settings API', 2: 'Prioritization Pipeline',
    3: 'Frontend API Client Types', 4: 'Scoring Weights API', 5: 'Vulnerability Groups API',
    6: 'Frontend Dependencies', 7: 'Inventory & Findings Client', 8: 'SPOC Notifications Plan',
    9: 'Asset & Reprioritize Client', 10: 'Migrations Runtime & Settings', 11: 'Nessus CSV Parser',
    12: 'External Deps & Design Mocks', 13: 'SOP Rules API', 14: 'Grouping Settings API',
    15: 'AI Settings Client', 16: 'Findings Route', 17: 'Lines of Business API', 18: 'Template Fields API',
    19: 'Table Cell Renderers', 20: 'TypeScript Config', 21: 'Exploit Intel Schemas', 22: 'AI Settings API',
    23: 'EPSS Score Client', 24: 'Ollama Ranker', 25: 'Scans Route', 26: 'Grouping Pipeline',
    27: 'Chart Components', 28: 'Theme & Chart Palette', 29: 'Solution Status Model',
    30: 'LOB/Scan API Client', 31: 'App Shell & Nav', 32: 'Legacy shell.js UI', 33: 'Ranked Results UI',
    34: 'Migration 0011 Solution Status', 35: 'Inventory Matcher', 36: 'Data Table Panel',
    37: 'Stacked Breakdown Chart', 38: 'Dashboard Page', 39: 'Test Fixtures', 40: 'SOP Rules Page',
    41: 'Template Settings Page', 42: 'App Entrypoint & Health', 43: 'Stat/KPI Tiles',
    44: 'Dashboard Mock (Design)', 45: 'Vulnerabilities List Mock', 46: 'Stitch Screenshot Extractor',
    47: 'LOB Inventory Mock', 48: 'Chart Tokens', 49: 'LOB Breakdown Chart', 50: 'Unique Vulnerabilities UI',
    51: 'SOP Matcher', 52: 'Migration 0010 Field Provenance', 53: 'Migration 0001 Initial Schema',
    54: 'Migration 0002 Template Dedup', 55: 'Migration 0003 Notification Log', 56: 'Migration 0004 LOB Inventory',
    57: 'Migration 0005 Exploit Intel', 58: 'Migration 0006 Raw Finding Fields', 59: 'Migration 0007 Exploit Links',
    60: 'Migration 0008 AI Risk Score', 61: 'Migration 0009 Risk Breakdown', 62: 'api package init',
    63: 'db package init', 64: 'grouping package init', 65: 'ingestion package init', 66: 'app package init',
    67: 'notifications package init', 68: 'schemas package init', 69: 'vulnerability_groups package init',
    70: 'tests package init', 71: 'Categorical Palette Dark', 72: 'Priority Mark Color',
    73: 'Severity Mark Color', 74: 'Solution Status Mark Color', 75: 'Vite Env Types', 76: 'Vite Config',
    77: 'Backend Package Root',
}
# fill any missing cid
for cid in communities:
    labels.setdefault(cid, 'Community ' + str(cid))

questions = suggest_questions(G, communities, labels)
report = generate(G, communities, cohesion, labels, analysis['gods'], analysis['surprises'], detection, tokens, '.', suggested_questions=questions)
Path('graphify-out/GRAPH_REPORT.md').write_text(report, encoding='utf-8')
Path('graphify-out/.graphify_labels.json').write_text(json.dumps({str(k): v for k, v in labels.items()}, ensure_ascii=False), encoding='utf-8')
print('Report updated with', len(labels), 'community labels')
