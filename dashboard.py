#!/usr/bin/env python3
"""
dashboard.py — Recon Copilot v3 Web Dashboard
==============================================
Tarama sonuçlarını tarayıcıda görselleştirir.
Kullanım:
  python3 dashboard.py                          # En son taramayı aç
  python3 dashboard.py --session recon_sessions/ABC123  # Belirli session
  python3 dashboard.py --demo                   # Demo veri ile
"""

import json
import sys
import os
import argparse
import webbrowser
import tempfile
from pathlib import Path
from http.server import HTTPServer, SimpleHTTPRequestHandler

def find_latest_session(base_dir="./recon_sessions"):
    """En son tarama session'ını bul."""
    base = Path(base_dir)
    if not base.exists():
        return None
    sessions = sorted(base.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
    for s in sessions:
        if (s / "recon.json").exists():
            return s / "recon.json"
    return None


def build_dashboard(data: dict) -> str:
    """JSON verisinden HTML dashboard oluştur."""
    json_str = json.dumps(data, ensure_ascii=False)
    
    return '''<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Recon Copilot v3 — Dashboard</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;700&family=Outfit:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
<style>
:root {
  --bg: #08090c; --bg2: #0d1017; --bg3: #131820; --bg4: #1a2233;
  --border: #1c2535; --border2: #253040;
  --text: #d0dae8; --text2: #7a8fa8; --text3: #4a5f78;
  --accent: #00c8ff; --accent2: #0090cc;
  --green: #00e87a; --red: #ff3b4a; --orange: #ff8c1a; --yellow: #ffd60a;
  --purple: #a78bfa;
  --radius: 8px;
  --font: 'Outfit', sans-serif; --mono: 'JetBrains Mono', monospace;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: var(--bg); color: var(--text); font-family: var(--font); font-size: 14px; line-height: 1.5; }
body::before { content:''; position:fixed; inset:0; background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.02) 2px,rgba(0,0,0,.02) 4px); pointer-events:none; z-index:9999; }

/* Header */
.header { background:var(--bg2); border-bottom:1px solid var(--border); padding:0 24px; height:56px; display:flex; align-items:center; justify-content:space-between; position:sticky; top:0; z-index:100; }
.logo { font-family:var(--font); font-weight:800; font-size:20px; color:var(--accent); letter-spacing:-0.5px; }
.logo span { color:var(--red); }
.header-info { font-family:var(--mono); font-size:11px; color:var(--text3); display:flex; gap:16px; align-items:center; }
.badge { padding:3px 10px; border-radius:12px; font-size:11px; font-weight:500; }
.badge-red { background:rgba(255,59,74,.15); color:var(--red); border:1px solid rgba(255,59,74,.3); }
.badge-green { background:rgba(0,232,122,.1); color:var(--green); border:1px solid rgba(0,232,122,.2); }

/* Layout */
.layout { display:grid; grid-template-columns:220px 1fr; min-height:calc(100vh - 56px); }

/* Sidebar */
.sidebar { background:var(--bg2); border-right:1px solid var(--border); padding:16px 0; overflow-y:auto; }
.nav-section { margin-bottom:16px; }
.nav-label { font-size:10px; font-weight:700; letter-spacing:2px; color:var(--text3); padding:8px 16px; text-transform:uppercase; }
.nav-btn { display:flex; align-items:center; gap:10px; width:100%; padding:10px 16px; background:none; border:none; color:var(--text2); font-family:var(--font); font-size:13px; cursor:pointer; border-left:2px solid transparent; transition:all .15s; }
.nav-btn:hover { background:var(--bg3); color:var(--text); }
.nav-btn.active { background:var(--bg3); color:var(--accent); border-left-color:var(--accent); }
.nav-count { margin-left:auto; background:var(--bg4); padding:1px 8px; border-radius:10px; font-size:10px; color:var(--text3); font-family:var(--mono); }
.nav-btn.active .nav-count { background:rgba(0,200,255,.12); color:var(--accent); }

/* Main */
.main { overflow-y:auto; padding:24px; }
.panel { display:none; }
.panel.active { display:block; }
.section-title { font-size:22px; font-weight:700; margin-bottom:8px; }
.section-sub { font-size:12px; color:var(--text3); margin-bottom:24px; }

/* Stats */
.stats { display:grid; grid-template-columns:repeat(auto-fill,minmax(140px,1fr)); gap:12px; margin-bottom:24px; }
.stat { background:var(--bg2); border:1px solid var(--border); border-radius:var(--radius); padding:16px; position:relative; overflow:hidden; }
.stat::before { content:''; position:absolute; top:0; left:0; right:0; height:2px; }
.stat.crit::before { background:var(--red); }
.stat.high::before { background:var(--orange); }
.stat.med::before { background:var(--yellow); }
.stat.info::before { background:var(--accent); }
.stat.ok::before { background:var(--green); }
.stat-val { font-size:32px; font-weight:800; line-height:1; margin-bottom:4px; }
.stat.crit .stat-val { color:var(--red); }
.stat.high .stat-val { color:var(--orange); }
.stat.info .stat-val { color:var(--accent); }
.stat.ok .stat-val { color:var(--green); }
.stat-label { font-size:10px; color:var(--text3); text-transform:uppercase; letter-spacing:1px; }

/* AI Block */
.ai-box { background:linear-gradient(135deg,rgba(167,139,250,.06),rgba(0,200,255,.04)); border:1px solid rgba(167,139,250,.2); border-radius:var(--radius); padding:20px; margin-bottom:24px; }
.ai-title { color:var(--purple); font-weight:700; font-size:14px; margin-bottom:10px; display:flex; align-items:center; gap:8px; }
.ai-text { color:var(--text); line-height:1.7; font-size:13px; }

/* Quick wins */
.qw { background:rgba(0,232,122,.04); border:1px solid rgba(0,232,122,.12); border-radius:var(--radius); padding:16px; margin-bottom:24px; }
.qw-title { color:var(--green); font-weight:700; font-size:13px; margin-bottom:12px; }
.qw-item { display:flex; gap:10px; padding:6px 0; border-bottom:1px solid rgba(0,232,122,.06); font-size:12px; color:var(--text2); line-height:1.5; }
.qw-item:last-child { border:none; }
.qw-num { color:var(--green); font-weight:700; min-width:16px; }

/* Table */
.tbl { width:100%; border-collapse:collapse; }
.tbl th { background:var(--bg2); border-bottom:1px solid var(--border); padding:10px 12px; text-align:left; font-size:10px; font-weight:700; letter-spacing:1.5px; color:var(--text3); text-transform:uppercase; position:sticky; top:0; }
.tbl td { padding:10px 12px; border-bottom:1px solid var(--border); font-size:12px; vertical-align:middle; }
.tbl tr { cursor:pointer; transition:background .1s; }
.tbl tr:hover td { background:var(--bg2); }

.url-cell { font-family:var(--mono); font-size:11px; color:var(--accent); max-width:350px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.risk-badge { display:inline-flex; padding:2px 8px; border-radius:10px; font-size:10px; font-weight:700; }
.risk-badge.CRITICAL { background:rgba(255,59,74,.12); color:var(--red); border:1px solid rgba(255,59,74,.25); }
.risk-badge.HIGH { background:rgba(255,140,26,.12); color:var(--orange); border:1px solid rgba(255,140,26,.25); }
.risk-badge.MEDIUM { background:rgba(255,214,10,.08); color:var(--yellow); border:1px solid rgba(255,214,10,.15); }
.risk-badge.LOW { background:rgba(0,200,255,.08); color:var(--accent); border:1px solid rgba(0,200,255,.15); }

.score-bar { display:flex; align-items:center; gap:6px; }
.bar-track { flex:1; background:var(--bg4); border-radius:2px; height:4px; min-width:60px; }
.bar-fill { height:100%; border-radius:2px; }
.bar-fill.crit { background:var(--red); }
.bar-fill.high { background:var(--orange); }
.bar-fill.med { background:var(--yellow); }
.bar-fill.low { background:var(--accent); }
.score-num { font-family:var(--mono); font-size:11px; font-weight:700; min-width:28px; text-align:right; }

.vuln-tag { display:inline-block; padding:1px 6px; background:rgba(255,214,10,.06); border:1px solid rgba(255,214,10,.12); border-radius:3px; font-size:10px; color:var(--yellow); margin:1px; white-space:nowrap; }
.bounty { color:var(--green); font-size:11px; font-family:var(--mono); white-space:nowrap; }

/* Detail row */
.detail-box { background:var(--bg3); border-top:1px solid var(--border); padding:16px 20px; display:grid; grid-template-columns:1fr 1fr; gap:20px; }
.detail-label { font-size:10px; font-weight:700; letter-spacing:1.5px; text-transform:uppercase; color:var(--text3); margin-bottom:8px; }
.detail-list li { padding:4px 0; color:var(--text2); font-size:12px; list-style:none; }
.detail-list li::before { content:'→ '; color:var(--accent); }
.payload { background:var(--bg4); border:1px solid var(--border2); padding:4px 10px; border-radius:3px; font-family:var(--mono); font-size:11px; color:var(--red); margin-bottom:4px; cursor:pointer; transition:background .15s; display:block; }
.payload:hover { background:rgba(255,59,74,.08); }
.payload.copied { color:var(--green); border-color:var(--green); }

/* Guide */
.guide-step { background:var(--bg2); border:1px solid var(--border); border-radius:var(--radius); padding:20px; margin-bottom:16px; position:relative; padding-left:60px; }
.guide-num { position:absolute; left:16px; top:18px; width:32px; height:32px; border-radius:50%; background:var(--accent); color:var(--bg); font-weight:800; font-size:16px; display:flex; align-items:center; justify-content:center; }
.guide-title { font-weight:700; font-size:15px; margin-bottom:6px; }
.guide-text { font-size:13px; color:var(--text2); line-height:1.6; }
.guide-cmd { font-family:var(--mono); font-size:12px; background:var(--bg3); border:1px solid var(--border); border-radius:4px; padding:8px 12px; margin-top:8px; color:var(--green); cursor:pointer; display:block; }
.guide-cmd:hover { border-color:var(--accent); }

/* Filter */
.filters { display:flex; gap:8px; margin-bottom:16px; flex-wrap:wrap; }
.filter-btn { padding:6px 14px; background:var(--bg2); border:1px solid var(--border2); color:var(--text2); font-family:var(--mono); font-size:11px; border-radius:var(--radius); cursor:pointer; transition:all .15s; }
.filter-btn:hover,.filter-btn.active { border-color:var(--accent); color:var(--accent); background:rgba(0,200,255,.06); }
.filter-btn.f-crit.active { border-color:var(--red); color:var(--red); background:rgba(255,59,74,.06); }
.filter-btn.f-high.active { border-color:var(--orange); color:var(--orange); background:rgba(255,140,26,.06); }
.search { flex:1; min-width:200px; background:var(--bg2); border:1px solid var(--border2); color:var(--text); font-family:var(--mono); font-size:12px; padding:8px 12px; border-radius:var(--radius); outline:none; }
.search:focus { border-color:var(--accent); }

.toast { position:fixed; bottom:20px; right:20px; background:var(--bg3); border:1px solid var(--green); color:var(--green); padding:10px 16px; border-radius:var(--radius); font-size:12px; opacity:0; transition:opacity .2s; z-index:9998; }
.toast.show { opacity:1; }

@media(max-width:768px) { .layout{grid-template-columns:1fr} .sidebar{display:none} .detail-box{grid-template-columns:1fr} }
</style>
</head>
<body>

<header class="header">
  <div class="logo">RECON<span>.</span>COPILOT <span style="font-size:11px;color:var(--text3);font-weight:400">v3</span></div>
  <div class="header-info">
    <span id="hdrTargets"></span>
    <span id="hdrSession" class="badge badge-green"></span>
  </div>
</header>

<div class="layout">
  <nav class="sidebar">
    <div class="nav-section">
      <div class="nav-label">Dashboard</div>
      <button class="nav-btn active" onclick="show('overview')">📊 Genel Bakış</button>
      <button class="nav-btn" onclick="show('findings')">🎯 Bulgular <span class="nav-count" id="nc-findings">0</span></button>
      <button class="nav-btn" onclick="show('params')">🔎 Parametreler</button>
      <button class="nav-btn" onclick="show('cloud')">☁️ Cloud</button>
      <button class="nav-btn" onclick="show('dorks')">🔍 Dork'lar</button>
    </div>
    <div class="nav-section">
      <div class="nav-label">Rehber</div>
      <button class="nav-btn" onclick="show('guide')">📖 Adım Adım</button>
      <button class="nav-btn" onclick="show('commands')">⌨️ Komutlar</button>
    </div>
  </nav>
  <main class="main">

    <!-- OVERVIEW -->
    <div class="panel active" id="p-overview">
      <div class="section-title">Genel Bakış</div>
      <div class="section-sub" id="overviewSub">Yükleniyor...</div>
      <div class="stats" id="statsGrid"></div>
      <div class="ai-box" id="aiBox" style="display:none">
        <div class="ai-title">🤖 AI Analizi</div>
        <div class="ai-text" id="aiText"></div>
      </div>
      <div class="qw" id="qwBox" style="display:none">
        <div class="qw-title">⚡ Hızlı Kontroller — Önce Bunları Yap</div>
        <div id="qwList"></div>
      </div>
    </div>

    <!-- FINDINGS -->
    <div class="panel" id="p-findings">
      <div class="section-title">Bulgular</div>
      <div class="section-sub">Skora göre sıralı. Tıkla → detay + payload.</div>
      <div class="filters">
        <input class="search" id="searchBox" placeholder="🔍 URL, vuln, tag ara..." oninput="filter()">
        <button class="filter-btn f-crit" onclick="toggleF('CRITICAL')">🔴 Critical</button>
        <button class="filter-btn f-high" onclick="toggleF('HIGH')">🟠 High</button>
        <button class="filter-btn" onclick="clearF()">✕ Temizle</button>
      </div>
      <table class="tbl"><thead><tr>
        <th>#</th><th>Risk</th><th>Skor</th><th>URL</th><th>Açıklar</th><th>Bounty</th>
      </tr></thead><tbody id="findBody"></tbody></table>
    </div>

    <!-- PARAMS -->
    <div class="panel" id="p-params">
      <div class="section-title">🔎 Parametre Analizi</div>
      <div class="section-sub">Tüm URL'lerdeki parametreler — hangi zafiyet için test edilmeli.</div>
      <div id="paramContent"></div>
    </div>

    <!-- CLOUD -->
    <div class="panel" id="p-cloud">
      <div class="section-title">☁️ Cloud Güvenlik</div>
      <div class="section-sub">AWS S3, GCP, Azure, Firebase, DigitalOcean bulguları.</div>
      <div id="cloudContent"></div>
    </div>

    <!-- DORKS -->
    <div class="panel" id="p-dorks">
      <div class="section-title">🔍 Dork Sonuçları</div>
      <div class="section-sub">Google Dork'ları — tıkla, Google'da ara.</div>
      <div id="dorkContent"></div>
    </div>

    <!-- GUIDE -->
    <div class="panel" id="p-guide">
      <div class="section-title">📖 Adım Adım Kullanım Rehberi</div>
      <div class="section-sub">Bu aracı nasıl kullanacaksın — sıfırdan bounty'e kadar.</div>
      <div id="guideContent"></div>
    </div>

    <!-- COMMANDS -->
    <div class="panel" id="p-commands">
      <div class="section-title">⌨️ Tüm Komutlar</div>
      <div class="section-sub">Kopyala yapıştır — her senaryo için hazır komut.</div>
      <div id="cmdContent"></div>
    </div>

  </main>
</div>
<div class="toast" id="toast"></div>

<script>
const D = ''' + json_str + ''';
const activeFilters = new Set();

document.addEventListener('DOMContentLoaded', init);

function init() {
  const m = D.meta || {};
  const s = D.stats || {};
  const rc = s.risk_counts || {};
  const ai = D.ai_analysis || {};

  document.getElementById('hdrTargets').textContent = (m.targets||[]).join(', ');
  document.getElementById('hdrSession').textContent = 'Session: '+(m.session_id||'?');
  document.getElementById('overviewSub').textContent = (m.targets||[]).join(', ')+' — '+(s.total_assets||0)+' asset';
  document.getElementById('nc-findings').textContent = (D.prioritized||[]).length;

  // Stats
  const grid = document.getElementById('statsGrid');
  [{c:'crit',v:rc.CRITICAL||0,l:'KRİTİK'},{c:'high',v:rc.HIGH||0,l:'YÜKSEK'},{c:'med',v:rc.MEDIUM||0,l:'ORTA'},
   {c:'info',v:s.total_assets||0,l:'TOPLAM'},{c:'ok',v:s.max_score||0,l:'MAX SKOR'}].forEach(s=>{
    grid.innerHTML+=`<div class="stat ${s.c}"><div class="stat-val">${s.v}</div><div class="stat-label">${s.l}</div></div>`;
  });

  // AI
  if(ai.summary){document.getElementById('aiBox').style.display='block';document.getElementById('aiText').textContent=ai.summary;}
  if(ai.quick_wins&&ai.quick_wins.length){
    document.getElementById('qwBox').style.display='block';
    const ql=document.getElementById('qwList');
    ai.quick_wins.forEach((q,i)=>{ql.innerHTML+=`<div class="qw-item"><span class="qw-num">${i+1}</span><span>${q}</span></div>`;});
  }

  buildFindings();
  buildCloud();
  buildDorks();
  buildGuide();
  buildCommands();
  buildParams();
}

function buildFindings(){
  const tb=document.getElementById('findBody');
  (D.prioritized||[]).forEach((a,i)=>{
    const r=a.risk_level||'INFO';
    const sc=r.toLowerCase();
    const vulns=(a.likely_vulns||[]).slice(0,3).map(v=>`<span class="vuln-tag">${v}</span>`).join('');
    const tr=document.createElement('tr');
    tr.dataset.url=(a.url||'').toLowerCase();
    tr.dataset.risk=r;
    tr.dataset.vulns=(a.likely_vulns||[]).join(' ').toLowerCase();
    tr.innerHTML=`
      <td style="color:var(--text3)">${i+1}</td>
      <td><span class="risk-badge ${r}">${r}</span></td>
      <td><div class="score-bar"><div class="bar-track"><div class="bar-fill ${sc}" style="width:${Math.round(a.score||0)}%"></div></div><span class="score-num" style="color:var(--${sc==='critical'?'red':sc==='high'?'orange':'accent'})">${(a.score||0).toFixed(1)}</span></div></td>
      <td class="url-cell" title="${a.url}">${a.url}</td>
      <td>${vulns}</td>
      <td class="bounty">${a.bounty_potential||'—'}</td>`;
    tr.onclick=()=>toggleDetail(tr,a,i+1);
    tb.appendChild(tr);
  });
}

function toggleDetail(tr,a,rank){
  const ex=document.getElementById('det-'+rank);
  if(ex){ex.remove();tr.classList.remove('expanded');return;}
  tr.classList.add('expanded');
  const d=document.createElement('tr');d.id='det-'+rank;
  const steps=(a.ai_suggestions||[]).map(s=>`<li>${s}</li>`).join('');
  const payloads=(a.ai_payloads||[]).map(p=>`<div class="payload" onclick="copy(this,'${p.replace(/'/g,"&#39;")}')">${p}</div>`).join('');
  const params=a.parameters?.length?a.parameters.map(p=>`<code style="background:var(--bg4);padding:1px 6px;border-radius:3px;font-size:11px;color:var(--yellow)">${p}</code>`).join(' '):'—';
  const tech=(a.tech_stack||[]).join(', ')||'—';
  d.innerHTML=`<td colspan="6"><div class="detail-box">
    <div>
      ${a.ai_summary?`<div style="background:rgba(167,139,250,.06);border:1px solid rgba(167,139,250,.15);border-radius:4px;padding:10px 14px;font-size:12px;margin-bottom:12px">🤖 ${a.ai_summary}</div>`:''}
      ${steps?`<div class="detail-label">Test Adımları</div><ul class="detail-list">${steps}</ul>`:''}
      ${payloads?`<div class="detail-label">Payload (tıkla kopyala)</div>${payloads}`:''}
    </div>
    <div>
      <div class="detail-label">Teknik Detay</div>
      <div style="font-size:12px;color:var(--text2)">
        <div style="margin-bottom:6px">Status: <strong>${a.status_code||'—'}</strong></div>
        <div style="margin-bottom:6px">Tech: ${tech}</div>
        <div style="margin-bottom:6px">Params: ${params}</div>
        <div style="margin-bottom:6px">Tags: ${(a.tags||[]).slice(0,5).map(t=>`<span style="background:var(--bg4);padding:1px 6px;border-radius:3px;font-size:10px;color:var(--text3)">${t}</span>`).join(' ')}</div>
      </div>
      <div style="margin-top:12px;color:var(--green);font-size:12px">💰 ${a.bounty_potential||'—'}</div>
      <a href="${a.url}" target="_blank" style="display:inline-block;margin-top:12px;padding:6px 14px;background:rgba(0,200,255,.06);border:1px solid rgba(0,200,255,.15);color:var(--accent);border-radius:4px;font-size:11px;text-decoration:none">Tarayıcıda Aç ↗</a>
    </div>
  </div></td>`;
  tr.after(d);
}

function buildCloud(){
  const el=document.getElementById('cloudContent');
  const cf=D.cloud_findings||[];
  if(!cf.length){el.innerHTML='<div style="color:var(--text3);padding:40px;text-align:center">Cloud bulgusu yok</div>';return;}
  cf.forEach(f=>{
    const icon={critical:'🔴',high:'🟠',medium:'🟡',low:'🔵'}[f.severity]||'⚪';
    el.innerHTML+=`<div style="background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:16px;margin-bottom:12px">
      <div style="font-weight:600">${icon} ${f.service?.toUpperCase()} — ${f.type}</div>
      <div style="font-family:var(--mono);font-size:11px;color:var(--accent);margin:6px 0">${f.url}</div>
      <div style="font-size:12px;color:var(--text2)">${f.evidence}</div>
      <div style="color:var(--green);font-size:12px;margin-top:6px">💰 ${f.bounty||'—'}</div>
    </div>`;
  });
}

function buildDorks(){
  const el=document.getElementById('dorkContent');
  const dr=D.dork_results||[];
  if(!dr.length){el.innerHTML='<div style="color:var(--text3);padding:40px;text-align:center">Dork sonucu yok</div>';return;}
  const cats={};
  dr.forEach(d=>{if(!cats[d.category])cats[d.category]=[];cats[d.category].push(d);});
  const icons={exposure:'💥',login:'🔑',error:'⚠️',cloud:'☁️',leak:'🚨'};
  for(const[cat,items]of Object.entries(cats)){
    el.innerHTML+=`<h3 style="margin:16px 0 8px;font-size:14px">${icons[cat]||'•'} ${cat.toUpperCase()}</h3>`;
    items.forEach(d=>{
      const icon={critical:'🔴',high:'🟠',medium:'🟡',low:'🔵'}[d.risk]||'⚪';
      el.innerHTML+=`<div style="background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:12px;margin-bottom:8px">
        <div style="font-size:12px">${icon} ${d.explanation||d.query||''}</div>
        <a href="${d.url}" target="_blank" style="font-family:var(--mono);font-size:11px;color:var(--accent);text-decoration:none">${d.url?.substring(0,80)||''}</a>
      </div>`;
    });
  }
}

function buildParams(){
  const el=document.getElementById('paramContent');
  // Extract params from prioritized assets
  const paramMap={};
  (D.prioritized||[]).concat(D.all_assets||[]).forEach(a=>{
    (a.parameters||[]).forEach(p=>{
      if(!paramMap[p.toLowerCase()])paramMap[p.toLowerCase()]={name:p,urls:new Set(),count:0};
      paramMap[p.toLowerCase()].urls.add(a.url);
      paramMap[p.toLowerCase()].count++;
    });
  });
  const vulnMap={id:'IDOR',user_id:'IDOR',url:'SSRF',callback:'SSRF',redirect:'SSRF',file:'LFI',path:'LFI',search:'SQLi',q:'SQLi',query:'SQLi',token:'Auth',password:'Auth',role:'Privilege',admin:'Privilege',price:'Business Logic',name:'XSS',message:'XSS'};
  const params=Object.values(paramMap).sort((a,b)=>b.count-a.count);
  if(!params.length){el.innerHTML='<div style="color:var(--text3);padding:40px;text-align:center">Parametre bulunamadı</div>';return;}
  let html='<table class="tbl"><thead><tr><th>Parametre</th><th>Zafiyet</th><th>Görülme</th><th>Örnek URL</th></tr></thead><tbody>';
  params.forEach(p=>{
    const vuln=vulnMap[p.name.toLowerCase()]||'';
    const icon=vuln?({SSRF:'🔴',SQLi:'🔴',LFI:'🔴',IDOR:'🟠',Auth:'🔴',Privilege:'🟠',XSS:'🟡','Business Logic':'🟠'}[vuln]||'🔵'):'⚪';
    const exUrl=[...p.urls][0]||'';
    html+=`<tr><td style="font-family:var(--mono);color:var(--yellow)">?${p.name}</td><td>${icon} ${vuln||'—'}</td><td>${p.count}</td><td class="url-cell">${exUrl.substring(0,60)}</td></tr>`;
  });
  html+='</tbody></table>';
  el.innerHTML=html;
}

function buildGuide(){
  const el=document.getElementById('guideContent');
  const steps=[
    {t:'Kurulum',d:'.env dosyasını doldur — API key\'lerini bir kez yaz, bir daha dokunma.',cmd:'cp .env.template .env && nano .env'},
    {t:'Demo Test',d:'Sistemin çalıştığını doğrula. 0.5 saniyede biter.',cmd:'python3 main.py --demo --all'},
    {t:'Program Seç',d:'HackerOne veya Bugcrowd\'a gir. Wildcard scope\'lu (*.hedef.com) bir program seç. Scope\'u dikkatlice oku.',cmd:'# hackerone.com veya bugcrowd.com'},
    {t:'İlk Tarama',d:'Seçtiğin programın domain\'ini tara. Bounty mode aktif, tüm modüller çalışır.',cmd:'python3 main.py -d hedef.com --bounty-mode --schema-discovery --all'},
    {t:'Raporu Oku',d:'recon_report.md dosyasını aç. CRITICAL listesinden başla. Her birinin altında "Test Adımları" ve "Payloadlar" var.',cmd:'cat recon_sessions/SESSION_ID/recon_report.md'},
    {t:'Burp Suite',d:'CRITICAL listesindeki ilk URL\'yi Burp Suite\'e at. Proxy → Intercept → Forward ile isteği yakala. Repeater\'a gönder.',cmd:'# Burp Suite Community Edition: portswigger.net/burp'},
    {t:'Manuel Test',d:'AI\'ın önerdiği payload\'ları Burp Repeater\'da dene. Response\'u incele. 200 + farklı kullanıcı verisi = IDOR.',cmd:'# Burp Repeater → payload yapıştır → Send'},
    {t:'Bug Bulduysan',d:'Bugcrowd veya HackerOne\'da "Submit Report" tıkla. Adımları yaz, screenshot ekle, CVSS skoru belirt.',cmd:'# Submit → Title, Description, Steps, Impact, CVSS'},
    {t:'Otomatik Tarama',d:'Her gece otomatik tarama kur. Yeni asset gelirse mail\'ine düşer.',cmd:'python3 scheduler.py -d hedef.com --every-day --time 03:00 --install-cron'},
  ];
  steps.forEach((s,i)=>{
    el.innerHTML+=`<div class="guide-step"><div class="guide-num">${i+1}</div><div class="guide-title">${s.t}</div><div class="guide-text">${s.d}</div><code class="guide-cmd" onclick="copy(this,'${s.cmd}')">${s.cmd}</code></div>`;
  });
}

function buildCommands(){
  const el=document.getElementById('cmdContent');
  const cmds=[
    {cat:'Temel',items:[
      {t:'Demo test',c:'python3 main.py --demo --all'},
      {t:'Tek domain',c:'python3 main.py -d hedef.com --all'},
      {t:'Bounty mode',c:'python3 main.py -d hedef.com --bounty-mode --all'},
      {t:'Schema discovery',c:'python3 main.py -d hedef.com --schema-discovery --all'},
    ]},
    {cat:'İleri',items:[
      {t:'Auth token ile',c:'python3 main.py -d hedef.com --auth-token "eyJ..." --schema-discovery --all'},
      {t:'Postman import',c:'python3 main.py -d hedef.com --import-collection api.json --all'},
      {t:'Nuclei ile',c:'python3 main.py -d hedef.com --nuclei --all'},
      {t:'Ekstra header',c:'python3 main.py -d hedef.com --header "X-Api-Key:abc123" --all'},
    ]},
    {cat:'Hızlı',items:[
      {t:'Sadece subdomain',c:'python3 main.py -d hedef.com --skip-urls --skip-js --all'},
      {t:'Probe yok (hızlı)',c:'python3 main.py -d hedef.com --skip-probing --all'},
      {t:'Dork yok',c:'python3 main.py -d hedef.com --skip-dorks --all'},
    ]},
    {cat:'Otomatik',items:[
      {t:'Her gece çalıştır',c:'python3 scheduler.py -d hedef.com --every-day --time 03:00 --install-cron'},
      {t:'6 saatte bir',c:'python3 scheduler.py -d hedef.com --every-hours 6'},
      {t:'Dashboard aç',c:'python3 dashboard.py'},
    ]},
  ];
  cmds.forEach(g=>{
    el.innerHTML+=`<h3 style="margin:16px 0 8px;font-size:14px">${g.cat}</h3>`;
    g.items.forEach(i=>{
      el.innerHTML+=`<div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
        <span style="font-size:12px;color:var(--text2);min-width:130px">${i.t}</span>
        <code class="guide-cmd" style="flex:1;margin:0" onclick="copy(this,'${i.c}')">${i.c}</code>
      </div>`;
    });
  });
}

function show(name){
  document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b=>b.classList.remove('active'));
  document.getElementById('p-'+name)?.classList.add('active');
  event?.target?.classList.add('active');
}

function filter(){
  const q=document.getElementById('searchBox').value.toLowerCase();
  document.querySelectorAll('#findBody tr:not([id^=det])').forEach(tr=>{
    const match=!q||tr.dataset.url?.includes(q)||tr.dataset.vulns?.includes(q);
    const riskMatch=activeFilters.size===0||activeFilters.has(tr.dataset.risk);
    tr.style.display=match&&riskMatch?'':'none';
  });
}
function toggleF(r){activeFilters.has(r)?activeFilters.delete(r):activeFilters.add(r);filter();}
function clearF(){activeFilters.clear();document.getElementById('searchBox').value='';filter();}

function copy(el,text){
  navigator.clipboard.writeText(text).catch(()=>{});
  el.classList.add('copied');
  const orig=el.textContent;
  el.textContent='✓ Kopyalandı';
  setTimeout(()=>{el.classList.remove('copied');el.textContent=orig;},1500);
  const t=document.getElementById('toast');t.textContent='Kopyalandı!';t.classList.add('show');
  setTimeout(()=>t.classList.remove('show'),1500);
}
</script>
</body>
</html>'''


def main():
    parser = argparse.ArgumentParser(description="Recon Copilot v3 Dashboard")
    parser.add_argument("--session", help="Session dizini veya recon.json yolu")
    parser.add_argument("--demo",    action="store_true", help="Demo veri ile")
    parser.add_argument("--port",    type=int, default=0, help="HTTP sunucu portu (0=dosya olarak aç)")
    args = parser.parse_args()

    # Veri yükle
    if args.session:
        p = Path(args.session)
        if p.is_dir():
            p = p / "recon.json"
        if not p.exists():
            print(f"Dosya bulunamadı: {p}")
            sys.exit(1)
        data = json.loads(p.read_text())
    elif args.demo:
        # Demo veri — main.py --demo --all çalıştırmış gibi
        data = {"meta":{"session_id":"demo","targets":["demo.example.com"]},
                "stats":{"total_assets":0,"risk_counts":{}},"prioritized":[],
                "ai_analysis":{"summary":"Demo modu — gerçek tarama yap ve dashboard'ı aç."}}
    else:
        # En son session'ı bul
        latest = find_latest_session()
        if not latest:
            print("Tarama sonucu bulunamadı.")
            print("Önce tarama yap: python3 main.py -d hedef.com --all")
            print("Sonra: python3 dashboard.py")
            sys.exit(1)
        data = json.loads(latest.read_text())
        print(f"Son tarama yüklendi: {latest}")

    # HTML oluştur
    html = build_dashboard(data)

    # Dosya olarak kaydet ve aç
    tmp = tempfile.NamedTemporaryFile(
        mode='w', suffix='.html', delete=False,
        encoding='utf-8', prefix='recon_dashboard_'
    )
    tmp.write(html)
    tmp.close()

    print(f"\n🎯 Recon Copilot Dashboard")
    print(f"   Dosya: {tmp.name}")
    print(f"   Tarayıcıda açılıyor...\n")

    webbrowser.open(f"file://{tmp.name}")


if __name__ == "__main__":
    main()
