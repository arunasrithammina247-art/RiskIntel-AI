"""Read-only, report-scoped graph viewer; no model calls or external assets."""
import json
import math
import re
from pathlib import Path


def report_workspace(root, output_dir):
    root = Path(root).resolve()
    output = Path(output_dir).resolve()
    if output == root / 'outputs':
        return 'risk_v2'  # Original sample workspace, not a new report.
    if output.parent != root / 'outputs' / 'reports' or not re.fullmatch(r'report_[0-9a-f]{12}', output.name):
        raise ValueError('Select a saved report in Report Analysis first.')
    manifest = json.loads((output / 'checkpoint.json').read_text(encoding='utf-8'))
    attempt = manifest.get('rag_attempt')
    if type(attempt) is not int or attempt < 1 or not manifest.get('stages', {}).get('rag'):
        raise ValueError('This report has no completed graph checkpoint.')
    if manifest.get('pending_invalidation'):
        raise ValueError('This report is being refreshed. Open a completed report.')
    return f'{output.name}_a{attempt}'


def load_graph(root, workspace, limit=150):
    from dotenv import dotenv_values
    from neo4j import GraphDatabase, READ_ACCESS
    import os
    if not re.fullmatch(r'(?:risk_v2|report_[0-9a-f]{12}_a[1-9][0-9]*)', workspace):
        raise ValueError('Invalid workspace')
    config = dict(dotenv_values(Path(root) / '.env', interpolate=False))
    config.update(os.environ)
    limit = max(1, min(int(limit), 300))
    uri = config.get('NEO4J_URI', 'bolt://127.0.0.1:7687')
    user = config.get('NEO4J_USERNAME', 'neo4j')
    password = config.get('NEO4J_PASSWORD')
    if not password:
        raise ValueError('Neo4j credentials missing in local configuration.')
    label = '`' + workspace + '`'  # Strict allowlist above, not user-supplied Cypher.
    with GraphDatabase.driver(uri, auth=(user, password), connection_timeout=5) as driver:
        # The existing Community instance falls back to its default database.
        with driver.session(default_access_mode=READ_ACCESS) as session:
            total_nodes = session.run(f'MATCH (n:{label}) RETURN count(n) AS count').single()['count']
            total_edges = session.run(f'MATCH (n:{label})-[r]->(m:{label}) RETURN count(r) AS count').single()['count']
            nodes = [dict(r) for r in session.run(f'''MATCH (n:{label})
                RETURN elementId(n) AS id, coalesce(n.entity_id, elementId(n)) AS name,
                coalesce(n.entity_type, 'Unknown') AS kind, coalesce(n.description, '') AS description
                ORDER BY name, id LIMIT $limit''', limit=limit)]
            edges = [dict(r) for r in session.run(f'''MATCH (n:{label})-[r]->(m:{label})
                WHERE elementId(n) IN $ids AND elementId(m) IN $ids
                RETURN elementId(n) AS source, elementId(m) AS target,
                type(r) AS kind, coalesce(r.description, '') AS description,
                coalesce(r.keywords, '') AS keywords LIMIT 1500''', ids=[n['id'] for n in nodes])]
    return nodes, edges, total_nodes, total_edges


def graph_html(nodes, edges):
    # Escape script delimiters even when entity names contain hostile report text.
    payload = json.dumps({'nodes':nodes,'edges':edges}, ensure_ascii=True, default=str).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
    return r'''<!doctype html><html><head><meta charset="utf-8"><style>
    body{font:14px system-ui;margin:0;background:#111827;color:#e2e8f0} .bar{display:flex;gap:8px;flex-wrap:wrap;padding:12px} input,select,button{background:#1e293b;color:#e2e8f0;border:1px solid #475569;border-radius:6px;padding:8px} svg{width:100%;height:460px;touch-action:none;background:#0b1220;display:block} .node{cursor:grab} .node text{font-size:10px;fill:#e2e8f0;pointer-events:none;paint-order:stroke;stroke:#0b1220;stroke-width:3px} .edge{stroke:#52647b;stroke-width:1;cursor:pointer} #detail{padding:12px;white-space:pre-wrap;overflow:auto;max-height:150px} </style></head><body>
    <div class="bar"><input id="search" placeholder="Search entities" aria-label="Search entities"><select id="kind" aria-label="Entity type"><option value="">All entity types</option></select><button id="reset">Reset view</button></div>
    <svg id="graph" viewBox="0 0 900 460" aria-label="Interactive report knowledge graph"><g id="viewport"></g></svg><div id="detail">Click a node or relationship for details. Drag nodes or background; scroll to zoom.</div>
    <script>const data=__DATA__;
    const svg=document.getElementById('graph'), view=document.getElementById('viewport'), detail=document.getElementById('detail'), ns='http://www.w3.org/2000/svg';
    const nodes=data.nodes, edges=data.edges, byId=new Map(nodes.map(n=>[n.id,n]));
    const types=[...new Set(nodes.map(n=>String(n.kind)))].sort(), palette=['#38bdf8','#fb7185','#2dd4bf','#fbbf24','#a78bfa','#4ade80','#f97316'];
    const select=document.getElementById('kind'); types.forEach(t=>{let o=document.createElement('option');o.value=t;o.textContent=t;select.append(o)});
    function el(tag,attrs,parent){const a=document.createElementNS(ns,tag);for(const [k,v] of Object.entries(attrs))a.setAttribute(k,v);parent.append(a);return a}
    nodes.forEach((n,i)=>{const a=i*2.39996323,r=28*Math.sqrt(i);n.x=450+r*Math.cos(a);n.y=230+r*Math.sin(a)*.72});
    // Small local force layout; bounded iterations and node count.
    for(let t=0;t<65;t++){for(let i=0;i<nodes.length;i++){const a=nodes[i];for(let j=i+1;j<nodes.length;j++){const b=nodes[j],dx=a.x-b.x,dy=a.y-b.y,d2=Math.max(dx*dx+dy*dy,25),f=90/d2;a.x+=dx*f;a.y+=dy*f;b.x-=dx*f;b.y-=dy*f;}}for(const e of edges){const a=byId.get(e.source),b=byId.get(e.target);if(!a||!b||a===b)continue;const dx=b.x-a.x,dy=b.y-a.y,d=Math.max(Math.hypot(dx,dy),1),f=(d-90)*.012/d;a.x+=dx*f;a.y+=dy*f;b.x-=dx*f;b.y-=dy*f}for(const a of nodes){a.x=Math.max(24,Math.min(876,a.x+(450-a.x)*.008));a.y=Math.max(22,Math.min(438,a.y+(230-a.y)*.008))}}
    const lines=edges.filter(e=>byId.has(e.source)&&byId.has(e.target)).map(e=>{const l=el('line',{class:'edge'},view);l.addEventListener('click',()=>{detail.textContent=byId.get(e.source).name+' → '+byId.get(e.target).name+'\n'+e.kind+' | '+e.keywords+'\n'+e.description});return {e,l}});
    let scale=1,tx=0,ty=0,drag=null;function transform(){view.setAttribute('transform',`translate(${tx} ${ty}) scale(${scale})`)}
    function point(ev){let p=svg.createSVGPoint();p.x=ev.clientX;p.y=ev.clientY;return p.matrixTransform(svg.getScreenCTM().inverse())}
    const groups=nodes.map(n=>{const g=el('g',{class:'node'},view);el('circle',{r:9,fill:palette[types.indexOf(String(n.kind))%palette.length],stroke:'#cbd5e1'},g);el('text',{x:13,y:4},g).textContent=String(n.name).slice(0,55);el('title',{},g).textContent=n.name;g.addEventListener('pointerdown',ev=>{ev.stopPropagation();drag={n};svg.setPointerCapture(ev.pointerId);detail.textContent=n.name+' ['+n.kind+']\n'+n.description});return {n,g}});
    function update(){for(const {e,l} of lines){const a=byId.get(e.source),b=byId.get(e.target);for(const [k,v] of Object.entries({x1:a.x,y1:a.y,x2:b.x,y2:b.y}))l.setAttribute(k,v)}for(const {n,g} of groups)g.setAttribute('transform',`translate(${n.x} ${n.y})`)}update();
    svg.addEventListener('pointerdown',ev=>{if(ev.target.classList.contains('edge'))return;const p=point(ev);drag={x:p.x-tx,y:p.y-ty};svg.setPointerCapture(ev.pointerId)});svg.addEventListener('pointermove',ev=>{if(!drag)return;const p=point(ev);if(drag.n){drag.n.x=(p.x-tx)/scale;drag.n.y=(p.y-ty)/scale;update()}else{tx=p.x-drag.x;ty=p.y-drag.y;transform()}});for(const k of ['pointerup','pointercancel','lostpointercapture'])svg.addEventListener(k,()=>drag=null);
    svg.addEventListener('wheel',ev=>{ev.preventDefault();const p=point(ev),s=Math.max(.25,Math.min(5,scale*Math.exp(-ev.deltaY*.001)));tx=p.x-(p.x-tx)*s/scale;ty=p.y-(p.y-ty)*s/scale;scale=s;transform()},{passive:false});
    document.getElementById('reset').onclick=()=>{scale=1;tx=ty=0;transform()};
    function filter(){const q=document.getElementById('search').value.toLowerCase(),t=select.value;const visible=new Set();for(const {n,g} of groups){const yes=(!t||String(n.kind)===t)&&String(n.name).toLowerCase().includes(q);g.style.opacity=yes?1:.08;g.style.pointerEvents=yes?'auto':'none';if(yes)visible.add(n.id)}for(const {e,l} of lines){const yes=visible.has(e.source)&&visible.has(e.target);l.style.opacity=yes?.8:.05;l.style.pointerEvents=yes?'auto':'none'}}document.getElementById('search').oninput=filter;select.onchange=filter;
    </script></body></html>'''.replace('__DATA__',payload,1)


def render_graph(root, output_dir):
    import streamlit as st
    import streamlit.components.v1 as components
    try:
        workspace = report_workspace(root, output_dir)
        st.caption('Graph workspace: ' + workspace)
        if workspace == 'risk_v2':
            st.warning('Original shared sample workspace; select a saved report for report-specific graph isolation.')
        limit = st.select_slider('Maximum displayed nodes', options=[50,100,150,200,300], value=150)
        nodes, edges, n, e = load_graph(root, workspace, limit)
        a,b,c=st.columns(3)
        a.metric('Workspace entities',n); b.metric('Workspace relationships',e); c.metric('Displayed entities',len(nodes))
        if not nodes:
            st.info('No stored graph entities found for this report.'); return
        if len(nodes)<n or len(edges)<e:
            st.caption(f'Displaying {len(nodes)} of {n} nodes and {len(edges)} of {e} relationships. Increase node limit to explore more.')
        components.html(graph_html(nodes, edges), height=680, scrolling=True)
        st.caption('AI-extracted graph relationships are not independently verified evidence.')
    except Exception as error:
        # Avoid rendering connection strings or secrets from driver exceptions.
        st.error('Unable to load the local graph. Check that Neo4j is running and a completed report is selected. ('+type(error).__name__+')')
