"""Local, static escaped HTML reports; no scripts or network dependencies."""
import html
import json
import os
import tempfile
from pathlib import Path

DEFAULT = Path('.pqdrill/last-report.json')


def initialize():
    directory = DEFAULT.parent
    if directory.is_symlink():
        raise ValueError('refusing symlink report directory')
    directory.mkdir(exist_ok=True)
    marker = directory / '.gitignore'
    try:
        with marker.open('x') as f:
            f.write('*\n')
    except FileExistsError:
        pass
    return {"kind": "init", "report_directory": str(directory), "next_step": "Instrument trusted test code with pqdrill.application.guarded_call; see README."}


def save(result):
    initialize()
    with tempfile.NamedTemporaryFile(mode='w', dir=DEFAULT.parent, delete=False) as f:
        name = f.name
        json.dump(result, f, indent=2)
    try:
        os.replace(name, DEFAULT)
    finally:
        Path(name).unlink(missing_ok=True)


def render(path):
    with path.open('rb') as f:
        raw = f.read(10_000_001)
    if len(raw) > 10_000_000:
        raise ValueError('report exceeds size limit')
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError('expected report object')
    esc = lambda x: html.escape(str(x), quote=True)
    def table(headers, rows):
        return '<div class="scroll"><table><thead><tr>'+''.join('<th>'+esc(h)+'</th>' for h in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in row)+'</tr>' for row in rows)+'</tbody></table></div>'
    def metric(label, value):
        return '<div class="metric"><span>'+esc(label)+'</span><strong>'+esc(value)+'</strong></div>'
    kind = data.get('kind','unknown')
    metrics, sections = [], []
    if kind in ('application-drill','retirement-drill'):
        counts = data.get('counts',{})
        for label in ('blocked','survived','inconclusive'):
            metrics.append(metric(label.title(),counts.get(label, 'unknown')))
        sections.append('<h2>Retirement scope</h2><p>'+esc(', '.join(map(str,data.get('retired',[]))))+'</p>')
        sections.append('<h2>Observed workflow outcomes</h2>'+table(['Workflow','Algorithm','Outcome'],[(r.get('id',''),r.get('algorithm',''),r.get('outcome','')) for r in data.get('workflows',[]) if isinstance(r,dict)]))
        if kind == 'application-drill':
            sections.append('<h2>Execution evidence</h2>'+table(['Phase','Exit code'], [('Baseline',data.get('baseline_exit_code')),('Retirement',data.get('retirement_exit_code'))])+'<p>Incomplete: '+esc(data.get('incomplete'))+'</p>')
    elif kind == 'benchmark':
        results = data.get('results',[])
        metrics.extend([metric('Algorithms',len(results)),metric('Trials per algorithm',data.get('iterations','unknown')),metric('Failed trials',sum(r.get('failed',0) for r in results))])
        sections.append('<h2>Measured operation latency</h2>'+table(['Algorithm','Phase','Samples','Median (ms)','P95 (ms)'],[(r['algorithm'],phase,v['samples'],v['median_ms'],v['p95_ms']) for r in results for phase,v in r.get('phases',{}).items()]))
        sections.append('<h2>Trial outcomes and output sizes</h2>'+table(['Algorithm','Status','Completed','Failed','Output bytes'],[(r['algorithm'],r['status'],r['completed'],r['failed'],r['output_bytes']) for r in results]))
        sections.append('<p>'+esc(data.get('openssl',''))+' · '+esc(data.get('environment',{}))+'</p>')
    elif kind == 'inventory':
        from collections import Counter
        findings = data.get('findings',[])
        metrics.extend([metric('Files scanned',data.get('files_scanned','unknown')),metric('Candidate references',len(findings)),metric('Review candidates',sum(r.get('posture') in ('quantum-vulnerable','legacy') for r in findings))])
        groups = Counter((r.get('path',''),r.get('algorithm',''),r.get('context','unknown')) for r in findings)
        sections.append('<h2>File-to-algorithm reference map</h2>'+table(['File','Algorithm','Context','References'],[(p,a,c,n) for (p,a,c),n in sorted(groups.items())]))
        sections.append('<h2>Scan coverage</h2><p>Truncated: '+esc(data.get('truncated'))+' · Skipped: '+esc(data.get('skipped'))+'</p>')
    limitations = ''.join('<li>'+esc(v)+'</li>' for v in data.get('limitations',[]))
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;"><title>PQDrill evidence report</title><style>'
        'body{font:15px system-ui;line-height:1.55;max-width:1100px;margin:2rem auto;padding:0 1.3rem;background:#f5f7fa;color:#172538}header{background:#14283e;color:white;padding:1.8rem 2rem;border-radius:12px}h1{margin:0;font-size:2rem}h2{font-size:1.25rem;margin-top:2rem}header p{margin:0.5rem 0 0;color:#dce5ef}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}.metric{background:white;border:1px solid #dbe2eb;padding:16px;border-radius:8px}.metric span{display:block;color:#48566b}.metric strong{font-size:2rem}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;background:white}td,th{border-bottom:1px solid #dbe2eb;text-align:left;padding:12px;overflow-wrap:anywhere}th{background:#e8edf3}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:white;padding:1rem}section{padding:0 0 1rem}li{margin:0.5rem 0}summary{cursor:pointer;font-weight:600}footer{color:#48566b;margin:2rem 0}</style></head><body><header><h1>PQDrill | Evidence report</h1><p>'+esc(kind)+' · Experimental assessment, not a certification</p></header><div class="metrics">'+''.join(metrics)+'</div><section>'+''.join(sections)+'</section><h2>Scope and limitations</h2><ul>'+limitations+'</ul><details><summary>Raw evidence JSON</summary><pre>'+esc(json.dumps(data,indent=2))+'</pre></details><footer>Local report · No external resources or telemetry</footer></body></html>')
