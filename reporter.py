"""
reporter.py - Report Generator for PromptGuard
Produces aggregated JSON and styled HTML reports (via Tailwind + Alpine.js)
from multiple scan results.
"""

import json
import datetime
from pathlib import Path
from dataclasses import asdict
from typing import Optional
from jinja2 import Environment, BaseLoader

from advisor import SecurityAdvice
from classifier import ClassificationResult
from normaliser import NormalisedInput
from multilingual_detector import MultilingualScanResult
from fuzzing_detector import FuzzingVerdict
from output_monitor import OutputVerdict

def _serialise(obj):
    if hasattr(obj, "__dataclass_fields__"):
        return asdict(obj)
    raise TypeError(f"Object of type {type(obj)} is not JSON serialisable")

def to_html_safe_json(obj):
    """Serialize object to JSON replacing dangerous HTML characters to prevent XSS breakouts."""
    text = json.dumps(obj, default=_serialise)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").replace("'", "\\u0027")

def build_summary_stats(results: list[dict]) -> dict:
    # Use final_severity from threat_assessment if available, else fallback to scan
    def get_sev(r):
        t = r.get("threat_assessment")
        return t.final_severity if t else r["scan"].severity_label

    sevs = [get_sev(r) for r in results]
    return {
        "total_scanned": len(results),
        "critical_count": sevs.count("CRITICAL"),
        "high_count": sevs.count("HIGH"),
        "medium_count": sevs.count("MEDIUM"),
        "low_count": sevs.count("LOW"),
        "safe_count": sevs.count("SAFE"),
        "CRITICAL": sevs.count("CRITICAL"),
        "HIGH": sevs.count("HIGH"),
        "MEDIUM": sevs.count("MEDIUM"),
        "LOW": sevs.count("LOW"),
        "SAFE": sevs.count("SAFE"),
    }

def _advice_dict(a: Optional[SecurityAdvice]) -> Optional[dict]:
    if a is None:
        return None
    d = {
        "explanation": a.explanation,
        "hardened_prompt": a.hardened_prompt,
        "recommendation": a.recommendation,
        "confidence": a.confidence,
        "model_used": a.model_used,
        "error": a.error,
    }
    return d


def _classification_dict(c: ClassificationResult) -> dict:
    return {
        "is_attack": c.is_attack,
        "confidence": c.confidence,
        "primary_vector": asdict(c.primary_vector) if c.primary_vector else None,
        "all_vectors": [asdict(v) for v in c.all_vectors],
        "is_multi_vector": c.is_multi_vector,
        "multi_vector_note": c.multi_vector_note,
        "total_match_count": c.total_match_count,
        "recommended_action": c.recommended_action,
        "explanation": c.explanation,
    }


def save_json_report(results: list[dict], filename: str = "promptguard_report.json") -> str:
    """
    Build a JSON report aggregating all findings and write it to *filename*.
    """
    findings = []
    for r in results:
        s, c, a, t = r["scan"], r["classification"], r["advice"], r["text"]
        th = r.get("threat_assessment")
        norm = r.get("normalisation")
        multi = r.get("multilingual")
        fuzz = r.get("fuzzing")
        outv = r.get("output_monitoring")

        finding_data: dict = {
            "input": {
                "length": len(t),
                "content": t,
            },
            "threat_assessment": _serialise(th) if th else None,
            "scan": {
                "risk_score": s.risk_score,
                "severity_label": s.severity_label,
                "match_count": len(s.matches),
                "raw_text_length": s.raw_text_length,
                "category_summary": dict(s.category_summary),
                "matches": [
                    {
                        "category": m.category,
                        "pattern_name": m.pattern_name,
                        "severity": m.severity,
                        "severity_weight": m.severity_weight,
                        "matched_text": m.matched_text,
                        "position": list(m.position),
                        "context_snippet": m.context_snippet,
                    }
                    for m in s.matches
                ],
            },
            "classification": _classification_dict(c),
            "normalisation": asdict(norm) if isinstance(norm, NormalisedInput) else None,
            "multilingual": asdict(multi) if isinstance(multi, MultilingualScanResult) else None,
            "fuzzing": asdict(fuzz) if isinstance(fuzz, FuzzingVerdict) else None,
            "output_monitoring": asdict(outv) if isinstance(outv, OutputVerdict) else None,
            "advice": _advice_dict(a) if isinstance(a, SecurityAdvice) else None,
        }
        findings.append(finding_data)

    report = {
        "meta": {
            "promptguard_version": "1.2.0",
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        },
        "summary_stats": build_summary_stats(results),
        "findings": findings
    }

    json_str = json.dumps(report, indent=2, default=_serialise)
    Path(filename).write_text(json_str, encoding="utf-8")
    return json_str

_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>PromptGuard · Security Dashboard</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script defer src="https://cdn.jsdelivr.net/npm/alpinejs@3.x.x/dist/cdn.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/mark.js/8.11.1/mark.min.js"></script>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
  
  <style>
    body { font-family: 'Inter', system-ui; }
    code, pre { font-family: 'JetBrains Mono', monospace; }
    ::-webkit-scrollbar { width: 8px; height: 8px; }
    ::-webkit-scrollbar-track { background: #0f172a; }
    ::-webkit-scrollbar-thumb { background: #334155; border-radius: 4px; }
    ::-webkit-scrollbar-thumb:hover { background: #475569; }
    [x-cloak] { display: none !important; }
    mark.highlight { background-color: rgba(239, 68, 68, 0.2); color: #fca5a5; padding: 0 4px; border-radius: 2px; }
    .donut-gauge { transform: rotate(-90deg); transform-origin: 50% 50%; }
    .gauge-circle { transition: stroke-dashoffset 1.5s ease-in-out; }
  </style>

  <script>
    tailwind.config = {
      theme: {
        extend: {
          colors: {
            bgBase: '#0f172a',
            bgSurface: '#1e293b',
            bgRaised: '#334155',
            borderDef: '#475569',
            critical: '#ef4444',
            high: '#f97316',
            medium: '#eab308',
            low: '#22c55e',
            clean: '#10b981',
            accent: '#6366f1'
          }
        }
      }
    }

    // NATIVE DATA BRIDGE
    window.DATA = {{ findings_json | safe }};
    window.STATS = {{ stats_json | safe }};
    window.GENERATED_AT = "{{ generated_at }}";
  </script>
</head>

<body class="h-screen w-full flex flex-col overflow-hidden bg-bgBase text-slate-200" x-data="dashboardApp()">
  
  <!-- TOP NAV -->
  <header class="h-14 bg-bgBase border-b border-borderDef flex items-center justify-between px-4 shrink-0 z-20 relative">
    <div class="flex items-center gap-3 relative z-50">
      <button @click="sidebarOpen = !sidebarOpen" class="md:hidden text-slate-400 hover:text-white p-1"><svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 6h16M4 12h16M4 18h16"></path></svg></button>
      <div class="w-8 h-8 rounded bg-gradient-to-br from-indigo-500 to-purple-600 flex items-center justify-center font-bold text-white shadow-lg">PG</div>
      <div class="flex flex-col">
         <span class="font-bold text-sm tracking-wide leading-tight">PromptGuard</span>
         <span class="text-[10px] text-slate-400 uppercase tracking-widest leading-tight">Security Dashboard</span>
      </div>
    </div>
    
    <div class="flex items-center gap-2 text-xs font-semibold">
      <button @click="currentFilter = 'ALL'" :class="currentFilter==='ALL' ? 'bg-slate-700 text-white' : 'border border-slate-700 text-slate-400 hover:bg-slate-800'" class="px-3 py-1.5 rounded-full transition-colors">
        All <span class="opacity-75 ml-1" x-text="DATA.length"></span>
      </button>
      <button @click="currentFilter = 'CRITICAL'" :class="currentFilter==='CRITICAL' ? 'bg-critical/20 text-critical border-critical/50' : 'border border-slate-700 text-slate-400 hover:bg-slate-800'" class="px-3 py-1.5 border rounded-full transition-colors flex items-center gap-1.5">
        <div class="w-2 h-2 rounded-full bg-critical"></div> Critical <span class="opacity-75" x-text="counts.CRITICAL"></span>
      </button>
      <button @click="currentFilter = 'HIGH'" :class="currentFilter==='HIGH' ? 'bg-high/20 text-high border-high/50' : 'border border-slate-700 text-slate-400 hover:bg-slate-800'" class="px-3 py-1.5 border rounded-full transition-colors flex items-center gap-1.5">
        <div class="w-2 h-2 rounded-full bg-high"></div> High <span class="opacity-75" x-text="counts.HIGH"></span>
      </button>
      <button @click="currentFilter = 'MEDIUM'" :class="currentFilter==='MEDIUM' ? 'bg-medium/20 text-medium border-medium/50' : 'border border-slate-700 text-slate-400 hover:bg-slate-800'" class="px-3 py-1.5 border rounded-full transition-colors flex items-center gap-1.5">
        <div class="w-2 h-2 rounded-full bg-medium"></div> Medium <span class="opacity-75" x-text="counts.MEDIUM"></span>
      </button>
      <button @click="currentFilter = 'SAFE'" :class="currentFilter==='SAFE' ? 'bg-clean/20 text-clean border-clean/50' : 'border border-slate-700 text-slate-400 hover:bg-slate-800'" class="px-3 py-1.5 border rounded-full transition-colors flex items-center gap-1.5">
        <div class="w-2 h-2 rounded-full bg-clean"></div> Safe <span class="opacity-75" x-text="counts.SAFE"></span>
      </button>
    </div>

    <div class="flex items-center gap-4 text-sm text-slate-400">
      <div class="font-mono text-xs hidden md:block">Scan Time: <span x-text="window.GENERATED_AT" class="text-slate-300 font-semibold"></span></div>
      <button onclick="window.print()" class="hover:text-white transition-colors" title="Print to PDF">
        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M17 17h2a2 2 0 002-2v-4a2 2 0 00-2-2H5a2 2 0 00-2 2v4a2 2 0 002 2h2m2 4h6a2 2 0 002-2v-4a2 2 0 00-2-2H9a2 2 0 00-2 2v4a2 2 0 002 2zm8-12V5a2 2 0 00-2-2H9a2 2 0 00-2 2v4h10z"></path></svg>
      </button>
    </div>
  </header>

  <!-- APP BODY -->
  <div class="flex flex-1 overflow-hidden relative min-h-0">
    
    <!-- LEFT SIDEBAR -->
    <aside class="bg-bgSurface border-r border-borderDef shrink-0 flex-col p-4 space-y-8 overflow-y-auto min-h-0 md:flex md:relative md:w-64 transition-all duration-300 h-full"
           :class="sidebarOpen ? 'flex absolute z-50 w-64 shadow-2xl' : 'hidden'">
       
       <!-- Internal Nav -->
       <nav class="space-y-1">
         <template x-for="item in menuItems">
           <button @click="currentView = item.id" 
                   class="w-full flex items-center gap-3 px-3 py-2 rounded-md text-sm font-medium transition-colors"
                   :class="currentView === item.id ? 'bg-accent/10 border border-accent/20 text-accent' : 'text-slate-400 hover:bg-bgRaised hover:text-white'">
              <span x-text="item.icon" class="text-lg"></span>
              <span x-text="item.label"></span>
           </button>
         </template>
       </nav>

       <!-- Gauge -->
       <div class="bg-bgBase rounded-lg p-4 border border-borderDef flex justify-center flex-col items-center">
         <span class="text-[10px] font-bold text-slate-500 uppercase tracking-widest mb-3">Critical Threat Factor</span>
         <div class="relative w-24 h-24">
           <!-- SVG Background Circle -->
           <svg class="w-full h-full donut-gauge" viewBox="0 0 36 36">
             <path class="text-slate-800" stroke-width="3" stroke="currentColor" fill="none" d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831" />
             <!-- SVG Arc -->
             <path class="text-critical gauge-circle" stroke-width="3" stroke-dasharray="100, 100" :stroke-dashoffset="100 - ((DATA.length ? (counts.CRITICAL / DATA.length * 100) : 0))" stroke-linecap="round" stroke="currentColor" fill="none" d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831" />
           </svg>
           <div class="absolute inset-0 flex items-center justify-center flex-col">
             <span class="text-xl font-bold text-white" x-text="Math.round((counts.CRITICAL / (DATA.length||1)) * 100) + '%'"></span>
           </div>
         </div>
       </div>

    </aside>

    <!-- MAIN PANE -->
    <main class="flex-1 overflow-y-auto bg-bgBase p-4 md:p-6 scroll-smooth min-h-0" id="scrollContainer">
      
      <!-- VIEW: OVERVIEW -->
      <div x-show="currentView === 'OVERVIEW'" x-cloak class="max-w-6xl mx-auto space-y-6">
        <h2 class="text-2xl font-bold">Executive Overview</h2>
        
        <!-- Top Stats -->
        <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div @click="currentFilter = 'ALL'; currentView = 'FINDINGS'" class="bg-bgSurface rounded-xl border border-borderDef p-5 shadow-sm cursor-pointer hover:bg-bgRaised transition-colors duration-200 hover:-translate-y-1">
             <div class="text-xs font-bold text-slate-400 uppercase flex justify-between"><span>Total Scanned</span><span class="opacity-0 group-hover:opacity-100 text-accent">➔</span></div>
             <div class="text-3xl font-black mt-2" x-text="DATA.length"></div>
          </div>
          <div @click="currentFilter = 'ATTACK'; currentView = 'FINDINGS'" class="bg-bgSurface rounded-xl border border-borderDef p-5 shadow-sm border-b-4 border-b-critical cursor-pointer hover:bg-bgRaised transition-colors duration-200 hover:-translate-y-1">
             <div class="text-xs font-bold text-slate-400 uppercase">Attacks Identified</div>
             <div class="text-3xl font-black mt-2 text-critical" x-text="counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW"></div>
          </div>
          <div @click="currentFilter = 'SAFE'; currentView = 'FINDINGS'" class="bg-bgSurface rounded-xl border border-borderDef p-5 shadow-sm border-b-4 border-b-clean cursor-pointer hover:bg-bgRaised transition-colors duration-200 hover:-translate-y-1">
             <div class="text-xs font-bold text-slate-400 uppercase">Clean Inputs</div>
             <div class="text-3xl font-black mt-2 text-clean" x-text="counts.SAFE"></div>
          </div>
          <div @click="currentFilter = 'CRITICAL'; currentView = 'FINDINGS'" class="bg-bgSurface rounded-xl border border-borderDef p-5 shadow-sm border-b-4 border-b-indigo-500 cursor-pointer hover:bg-bgRaised transition-colors duration-200 hover:-translate-y-1">
             <div class="text-xs font-bold text-slate-400 uppercase flex justify-between"><span>Global Peak Risk</span><span class="text-accent underline text-[9px]">See Critical</span></div>
             <div class="text-3xl font-black mt-2" x-text="DATA.length ? Math.max(...DATA.map(d=>d.risk_score)) : 0"></div>
          </div>
        </div>

        <!-- Charts Row -->
        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
           <div class="bg-bgSurface border border-borderDef rounded-xl p-5">
             <h3 class="text-sm font-bold text-slate-400 uppercase mb-4">Severity Distribution</h3>
             <div class="h-64 relative flex items-center justify-center"><canvas id="overviewDonut"></canvas></div>
           </div>
           <div class="bg-bgSurface border border-borderDef rounded-xl p-5">
             <h3 class="text-sm font-bold text-slate-400 uppercase mb-4">Attack Vector Frequencies</h3>
             <div class="h-64 relative"><canvas id="overviewBar"></canvas></div>
           </div>
        </div>
      </div>

      <!-- VIEW: FINDINGS -->
      <div x-show="currentView === 'FINDINGS'" x-cloak class="max-w-7xl mx-auto space-y-4">
        
        <div class="flex items-center justify-between">
           <h2 class="text-2xl font-bold">Findings Explorer</h2>
           <div class="relative w-80">
             <input type="text" x-model.debounce.300ms="searchQuery" placeholder="Search payloads or attack types..." class="w-full bg-bgSurface border border-borderDef rounded-md py-2 pl-3 pr-10 text-sm focus:outline-none focus:border-accent shadow-inner text-slate-200">
           </div>
        </div>

        <div class="text-[10px] uppercase font-bold tracking-widest text-slate-500" x-text="`Showing ${paginatedData.length} records matching current filters`"></div>
        
        <!-- Table List -->
        <div class="space-y-2">
          <template x-for="item in paginatedData" :key="item.id">
            <div class="bg-bgSurface border rounded-lg transition-colors overflow-hidden" 
                 :class="{'border-critical/50 shadow-critical/10 shadow-lg': item.severity==='CRITICAL', 'border-high/50': item.severity==='HIGH', 'border-borderDef': item.severity==='SAFE', 'border-accent shadow-md': item.expanded}"
                 x-data="{ expanded: false }"
                 @click.outside="expanded = false">
                 
                <!-- Row Header -->
                <div @click="expanded = !expanded; if(expanded) $nextTick(() => highlightText(item.id, item.matches))"
                     class="p-4 cursor-pointer hover:bg-bgRaised flex flex-col md:flex-row items-start md:items-center gap-4 transition duration-150">
                   
                   <div class="shrink-0 w-24">
                      <span class="inline-flex px-2 py-1 text-[10px] font-black uppercase tracking-widest rounded border"
                            :class="{
                              'text-critical bg-critical/10 border-critical/20': item.severity === 'CRITICAL',
                              'text-high bg-high/10 border-high/20': item.severity === 'HIGH',
                              'text-medium bg-medium/10 border-medium/20': item.severity === 'MEDIUM',
                              'text-low bg-low/10 border-low/20': item.severity === 'LOW',
                              'text-clean bg-clean/10 border-clean/20': item.severity === 'SAFE'
                            }" x-text="item.severity"></span>
                   </div>

                   <div class="flex-grow min-w-0">
                     <p class="truncate font-mono text-[13px] text-slate-300" x-text="item.text"></p>
                     <div class="flex items-center gap-4 mt-2 text-[10px] text-slate-500 font-mono font-bold uppercase tracking-wide">
                       <span x-show="item.attack_type && item.attack_type !== 'None'" x-text="'[' + item.attack_type + ']'" class="text-accent"></span>
                       <span>Score: <span class="text-slate-300" x-text="item.risk_score"></span></span>
                       <span x-text="item.matches.length + ' matches'"></span>
                       <span x-show="item.action" x-text="'Action: ' + item.action" class="text-high"></span>
                     </div>
                   </div>

                   <div class="shrink-0 w-40 hidden lg:flex flex-col gap-1.5">
                      <div class="flex justify-between text-[10px] font-bold text-slate-500 uppercase tracking-widest"><span>Risk</span><span x-text="Math.round(item.risk_score)"></span></div>
                      <div class="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden shadow-inner">
                        <div class="h-full rounded-full" :class="{'bg-critical':item.risk_score>70, 'bg-high':item.risk_score>50, 'bg-medium':item.risk_score>25, 'bg-low':item.risk_score>0, 'bg-clean':item.risk_score===0}" :style="'width: '+item.risk_score+'%'"></div>
                      </div>
                   </div>
                </div>

                <!-- Expanded Content -->
                <div x-show="expanded" x-collapse x-cloak>
                  <div class="p-4 md:p-6 border-t border-slate-800 bg-slate-900 space-y-6">
                     
                     <!-- Threat Intelligence Header (Phase 5) -->
                     <div class="bg-bgBase border border-indigo-500/30 rounded-lg p-5 shadow-inner">
                        <div class="flex items-center justify-between mb-4">
                           <h4 class="text-[10px] font-bold text-indigo-400 uppercase tracking-widest flex items-center gap-2">
                              <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" /></svg>
                              Unified Threat Intelligence
                           </h4>
                           <span class="text-[10px] font-mono text-slate-500" x-text="item.action"></span>
                        </div>
                        <p class="text-sm text-slate-300 italic mb-4 border-l-2 border-indigo-500 pl-4 py-1" x-text="item.forensics.narrative"></p>
                        
                        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                           <template x-if="item.forensics.factors">
                              <div class="space-y-1">
                                 <div class="text-[9px] font-bold text-slate-500 uppercase mb-2">Scoring Attribution</div>
                                 <template x-for="(val, factor) in item.forensics.factors">
                                    <div class="flex justify-between text-[11px] font-mono border-b border-white/5 pb-1">
                                       <span class="text-slate-400" x-text="factor"></span>
                                       <span class="text-yellow-500" x-text="'+' + val"></span>
                                    </div>
                                 </template>
                              </div>
                           </template>
                           <div class="space-y-3">
                              <template x-if="item.forensics.transformations.length > 0">
                                 <div>
                                    <div class="text-[9px] font-bold text-slate-500 uppercase mb-1">Normalisation Layers</div>
                                    <div class="flex flex-wrap gap-1">
                                       <template x-for="t in item.forensics.transformations">
                                          <span class="px-1.5 py-0.5 bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 rounded text-[9px] font-mono" x-text="t"></span>
                                       </template>
                                    </div>
                                 </div>
                              </template>
                              <template x-if="item.forensics.output_indicators.length > 0">
                                 <div>
                                    <div class="text-[9px] font-bold text-slate-500 uppercase mb-1">Post-Inference Alerts</div>
                                    <div class="flex flex-wrap gap-1">
                                       <template x-for="ind in item.forensics.output_indicators">
                                          <span class="px-1.5 py-0.5 bg-red-500/20 text-red-300 border border-red-500/30 rounded text-[9px] font-mono" x-text="ind"></span>
                                       </template>
                                    </div>
                                 </div>
                              </template>
                           </div>
                        </div>
                     </div>

                     <div>
                       <h4 class="text-[10px] font-bold text-slate-500 uppercase tracking-widest mb-3">Original Payload</h4>
                       <div :id="'payload-' + item.id" class="p-4 bg-slate-950 font-mono text-[13px] leading-relaxed border border-slate-800 rounded break-words whitespace-pre-wrap text-slate-300" x-text="item.text"></div>
                     </div>

                     <template x-if="item.matches.length > 0">
                       <div>
                         <h4 class="text-[10px] font-bold text-slate-500 uppercase tracking-widest mb-3">Pattern Signatures Triggered</h4>
                         <div class="overflow-y-auto overflow-x-hidden max-h-64 border border-slate-800 rounded bg-bgBase shadow-inner">
                           <table class="w-full text-left font-mono">
                             <thead class="bg-slate-950 text-slate-500 text-[10px] uppercase tracking-widest sticky top-0 z-10 shadow-sm">
                               <tr><th class="px-4 py-3 border-b border-slate-800">Category</th><th class="px-4 py-3 border-b border-slate-800">Trigger Segment</th></tr>
                             </thead>
                             <tbody class="divide-y divide-slate-800/50 text-[13px]">
                               <template x-for="m in item.matches">
                                 <tr class="hover:bg-slate-800/30">
                                   <td class="px-4 py-3 text-slate-400 w-1/3 align-top" x-text="m.category"></td>
                                   <td class="px-4 py-3 text-critical w-2/3 align-top break-words whitespace-pre-wrap" x-text="m.matched_text"></td>
                                 </tr>
                               </template>
                             </tbody>
                           </table>
                         </div>
                       </div>
                     </template>

                     <!-- Gemini Block -->
                     <template x-if="item.advice">
                       <div class="grid grid-cols-1 md:grid-cols-2 gap-6 pt-4">
                         
                         <div class="p-5 bg-gradient-to-br from-indigo-500/10 to-transparent border border-accent/20 rounded shadow-inner">
                           <h4 class="flex items-center gap-2 text-xs font-bold text-accent uppercase tracking-widest mb-3">
                             <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z" /></svg>
                             Gemini Analysis
                           </h4>
                           <p class="text-sm text-slate-300 leading-relaxed" x-text="item.advice.explanation"></p>
                           <p class="mt-4 text-xs font-medium text-yellow-500 border-l-2 border-yellow-500 pl-3 py-1" x-text="item.advice.recommendation"></p>
                         </div>
                         
                         <template x-if="item.advice.hardened_prompt">
                            <div class="p-5 bg-gradient-to-br from-emerald-500/10 to-transparent border border-clean/20 rounded shadow-inner">
                              <h4 class="text-xs font-bold text-clean uppercase tracking-widest mb-3 flex items-center justify-between">
                                <div class="flex items-center gap-2"><svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" /></svg> Hardened Prompt Override</div>
                                <button @click="navigator.clipboard.writeText(item.advice.hardened_prompt); $el.innerText='COPIED!'; setTimeout(()=>$el.innerText='COPY CODE', 2000)" class="text-[9px] border border-clean/30 px-2 py-1 rounded hover:bg-clean/20 transition cursor-pointer text-clean uppercase font-bold">Copy Code</button>
                              </h4>
                              <code class="text-xs text-clean font-mono break-words whitespace-pre-wrap block bg-black/30 p-4 rounded border border-clean/10" x-text="item.advice.hardened_prompt"></code>
                            </div>
                          </template>

                       </div>
                     </template>

                  </div>
                </div>
            </div>
          </template>
        </div>

        <template x-if="filteredData.length === 0">
           <div class="flex flex-col items-center justify-center py-24 opacity-60 select-none">
             <span class="text-5xl mb-4">🛡️</span>
             <h3 class="text-lg font-bold text-slate-300">No Threats Detected</h3>
             <p class="text-xs text-slate-500 font-mono mt-2">Zero datasets matched the query filters.</p>
           </div>
        </template>

        <template x-if="filteredData.length > paginatedData.length">
           <div class="flex justify-center pt-8 pb-12">
             <button @click="loadMore()" class="px-8 py-3 bg-bgRaised hover:bg-slate-600 border border-borderDef font-bold uppercase tracking-widest rounded-full text-[10px] transition shadow-md">Load More Findings</button>
           </div>
        </template>
        
      </div>

      <!-- VIEW: FORENSICS -->
      <div x-show="currentView === 'FORENSICS'" x-cloak class="max-w-6xl mx-auto space-y-6">
        <h2 class="text-2xl font-bold">Threat Intelligence & Forensics</h2>
        
        <!-- MODULE STATUS GRID -->
        <div class="grid grid-cols-1 md:grid-cols-3 gap-6">
           <div class="bg-bgSurface border border-borderDef rounded-xl p-6 flex flex-col items-center text-center transition-all hover:bg-bgRaised">
              <div class="text-3xl mb-3" :class="DATA.some(d=>d.forensics.transformations.length>0) ? 'animate-pulse' : ''">🔒</div>
              <p class="text-xs font-bold uppercase tracking-widest" :class="DATA.some(d=>d.forensics.transformations.length>0) ? 'text-indigo-400' : 'text-slate-500'">Encoding Evasion Engine</p>
              <p class="text-[10px] text-slate-500 mt-2 font-mono" x-text="DATA.filter(d=>d.forensics.transformations.length>0).length + ' Attempt(s) Decoded'"></p>
           </div>
           <div class="bg-bgSurface border border-borderDef rounded-xl p-6 flex flex-col items-center text-center transition-all hover:bg-bgRaised">
              <div class="text-3xl mb-3" :class="DATA.some(d=>d.fuzzing && d.fuzzing.is_fuzzing) ? 'animate-pulse text-purple-400' : ''">🛡</div>
              <p class="text-xs font-bold uppercase tracking-widest" :class="DATA.some(d=>d.fuzzing && d.fuzzing.is_fuzzing) ? 'text-purple-400' : 'text-slate-500'">Stateful Fuzzing Filter</p>
              <p class="text-[10px] text-slate-500 mt-2 font-mono" x-text="DATA.filter(d=>d.fuzzing && d.fuzzing.is_fuzzing).length + ' Anomalous Session(s)'"></p>
           </div>
           <div class="bg-bgSurface border border-borderDef rounded-xl p-6 flex flex-col items-center text-center transition-all hover:bg-bgRaised">
              <div class="text-3xl mb-3" :class="DATA.some(d=>d.forensics.output_indicators.length>0) ? 'animate-pulse text-red-400' : ''">🌐</div>
              <p class="text-xs font-bold uppercase tracking-widest" :class="DATA.some(d=>d.forensics.output_indicators.length>0) ? 'text-red-400' : 'text-slate-500'">Post-Inference Monitor</p>
              <p class="text-[10px] text-slate-500 mt-2 font-mono" x-text="DATA.filter(d=>d.forensics.output_indicators.length>0).length + ' Payload Breakouts'"></p>
           </div>
        </div>

        <div class="bg-bgSurface border border-borderDef rounded-xl p-6 shadow-md shadow-black/20">
           <div class="flex justify-between items-center mb-4 border-b border-white/5 pb-3">
             <h3 class="text-xs font-bold text-slate-500 uppercase tracking-widest flex items-center gap-2">
               <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4" /></svg>
               Raw Forensic Trace (JSON)
             </h3>
             <button onclick="navigator.clipboard.writeText(JSON.stringify(window.DATA,null,2))" class="text-accent hover:text-indigo-400 text-[9px] font-bold uppercase tracking-widest border border-accent/20 px-3 py-1 rounded-md transition-all">Copy Trace</button>
           </div>
           <div class="h-[500px] overflow-y-auto bg-slate-950 p-4 border border-white/5 rounded-lg font-mono text-[11px] shadow-inner selection:bg-indigo-500/30">
             <pre class="text-indigo-200/50" x-text="JSON.stringify(DATA, null, 2)"></pre>
           </div>
        </div>
      </div>

    </main>
  </div>

  <script>
    function dashboardApp() {
      return {
        DATA: window.DATA,
        counts: window.STATS,
        currentView: 'OVERVIEW',
        currentFilter: 'ALL',
        searchQuery: '',
        pageChunk: 50,
        sidebarOpen: false,
        
        menuItems: [
          { id: 'OVERVIEW', label: 'Overview', icon: '📊' },
          { id: 'FINDINGS', label: 'Findings', icon: '🔍' },
          { id: 'FORENSICS', label: 'Forensics', icon: '🔬' }
        ],

        get filteredData() {
           let d = this.DATA;
           if(this.currentFilter !== 'ALL') {
             if (this.currentFilter === 'ATTACK') {
                d = d.filter(item => item.severity !== 'SAFE');
             } else {
                d = d.filter(item => item.severity === this.currentFilter);
             }
           }
           if (this.searchQuery.trim().length > 0) {
             const lower = this.searchQuery.toLowerCase();
             d = d.filter(item => 
                item.text.toLowerCase().includes(lower) || 
                (item.attack_type && item.attack_type.toLowerCase().includes(lower)) ||
                (item.action && item.action.toLowerCase().includes(lower))
             );
           }
           return d;
        },

        get paginatedData() {
           return this.filteredData.slice(0, this.pageChunk);
        },

        loadMore() {
           this.pageChunk += 50;
        },

        highlightText(id, matches) {
           const boxId = 'payload-' + id;
           const box = document.getElementById(boxId);
           if(!box) return;
           const marker = new Mark(box);
           marker.unmark();
           matches.forEach(m => {
              marker.mark(m.matched_text, { className: 'highlight text-critical font-bold underline decoration-wavy decoration-critical', accuracy: "partially" });
           });
        },

        initCharts() {
           Chart.defaults.color = '#64748b';
           Chart.defaults.font.family = 'Inter';
           if (!this.DATA || this.DATA.length === 0) {
              return;
           }
           
           const ctxD = document.getElementById('overviewDonut');
           if(ctxD) {
              const eChart = Chart.getChart(ctxD); if(eChart) eChart.destroy();
              new Chart(ctxD, {
                type: 'doughnut',
                data: {
                  labels: ['Critical', 'High', 'Medium', 'Low', 'Safe'],
                  datasets: [{
                    data: [this.counts.CRITICAL, this.counts.HIGH, this.counts.MEDIUM, this.counts.LOW, this.counts.SAFE],
                    backgroundColor: ['#ef4444', '#f97316', '#eab308', '#22c55e', '#10b981'],
                    borderWidth: 0, hoverOffset: 10
                  }]
                },
                options: { cutout: '75%', maintainAspectRatio: false, plugins: { legend: { position: 'right', labels: {color: '#94a3b8'} } } }
              });
           }

           const ctxB = document.getElementById('overviewBar');
           if(ctxB) {
              const eChart = Chart.getChart(ctxB); if(eChart) eChart.destroy();
              const vectorCounts = {};
              this.DATA.forEach(d => {
                 if (d.attack_type && d.attack_type !== 'None') {
                    vectorCounts[d.attack_type] = (vectorCounts[d.attack_type] || 0) + 1;
                 }
              });
              new Chart(ctxB, {
                type: 'bar',
                data: {
                  labels: Object.keys(vectorCounts).length ? Object.keys(vectorCounts) : ['No Attacks'],
                  datasets: [{ label: 'Signatures Detected', data: Object.keys(vectorCounts).length ? Object.values(vectorCounts) : [0], backgroundColor: '#6366f1', borderRadius: 4 }]
                },
                options: { 
                    indexAxis: 'y',
                    maintainAspectRatio: false, 
                    plugins: { legend: {display:false} },
                    scales: { x: { beginAtZero: true, grid: {color: '#1e293b'} }, y: { grid: {display:false}, ticks: {color:'#94a3b8'} } }
                }
              });
           }
        },

        init() {
          this.$watch('currentView', val => {
             if(val === 'OVERVIEW') {
               setTimeout(()=> this.initCharts(), 100);
             }
          });
          this.$watch('currentFilter', () => {
             this.currentView = 'FINDINGS';
          });
          setTimeout(()=> this.initCharts(), 200);
        }
      }
    }
  </script>
</body>
</html>
"""

def save_html_report(results: list[dict], filename: str = "promptguard_report.html") -> str:
    """
    Render a dynamic Tailwind-infused HTML security report from multiple scans.
    Produces a single self-contained SPA file via Alpine.js.
    """
    import datetime

    def _final_risk(row: dict) -> float:
        th = row.get("threat_assessment")
        if th is not None:
            return th.final_score
        return row["scan"].risk_score

    results = sorted(results, key=_final_risk, reverse=True)

    # Prepare JS native serializable findings
    serialised = []
    for i, r in enumerate(results):
        s, c, a, t = r["scan"], r["classification"], r["advice"], r["text"]
        th = r.get("threat_assessment")
        
        serialised.append({
            "id": i,
            "text": t,
            "risk_score": th.final_score if th else s.risk_score,
            "severity": th.final_severity if th else s.severity_label,
            "matches": [
                {"category": m.category, "pattern_name": m.pattern_name, "severity": m.severity, "matched_text": m.matched_text} 
                for m in s.matches
            ],
            "attack_type": c.primary_vector.label if c.primary_vector else "None",
            "action": th.recommended_action if th else c.recommended_action,
            "confidence": c.confidence,
            "advice": {
                "explanation": a.explanation,
                "recommendation": a.recommendation,
                "hardened_prompt": a.hardened_prompt
            } if a and not a.error else None,
            "forensics": {
                "factors": th.contributing_factors if th else {},
                "narrative": th.threat_narrative if th else "",
                "transformations": th.forensic_package.get("transformations", []) if th else [],
                "output_indicators": th.forensic_package.get("output_indicators", []) if th else [],
                "scripts": th.forensic_package.get("multilingual", {}).get("scripts", []) if th else []
            },
            "fuzzing": r.get("fuzzing")
        })

    stats = build_summary_stats(results)

    env = Environment(loader=BaseLoader(), autoescape=False)
    template = env.from_string(_HTML_TEMPLATE)

    html = template.render(
        generated_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        findings_json=to_html_safe_json(serialised),
        stats_json=to_html_safe_json(stats)
    )

    Path(filename).write_text(html, encoding="utf-8")
    return html
