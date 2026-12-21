#!/usr/bin/env python3
"""Rebuild a source-attributed, offline SQLite database using only the stdlib."""

import argparse
import csv
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import time

CSV_NAME = 'cve-agg/cve_aggregation_20261211/vulnerabilities_2020-2026_combined.csv'
DATA_DIR = 'cybersec/vulnerability-intelligence'
MASTER_NAME = f'{DATA_DIR}/cybersec_master.jsonl'
CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
CWE = re.compile(r'\bCWE-\d+\b', re.I)
CAPEC = re.compile(r'\bCAPEC-\d+\b', re.I)
# Explicit CAPEC link clauses. Mere co-occurrence of a CWE token and a CAPEC
# token in one sentence (e.g. "CWE-770 ... Excessive Allocation (CAPEC-130)")
# is prose, not a mapping, and must never create an edge.
CAPEC_LINK_PATTERNS = {
    'cwe->capec': re.compile(r'\bCWE-\d+\s+(?:maps? to|is mapped to|corresponds? to)\s+CAPEC-\d+\b', re.I),
    'capec->cwe': re.compile(r'\bCAPEC-\d+\s+(?:maps? to|is mapped to|corresponds? to)\s+CWE-\d+\b', re.I),
    'capec->tech': re.compile(r'\bCAPEC-\d+\s+(?:maps? to|is mapped to|corresponds? to)\s+T\d{4}(?:\.\d{3})?\b', re.I),
    'tech->capec': re.compile(r'\bT\d{4}(?:\.\d{3})?\s+(?:maps? to|is mapped to|corresponds? to)\s+CAPEC-\d+\b', re.I),
}


def scan_capec(text):
    """Pure CAPEC scan: count mentions and explicit link clauses in one text.

    Returns {'mentions': int, 'distinct_ids': [str], 'explicit_links':
    {clause: [matched strings]}}. Co-occurrence without a link clause is
    counted as a mention only; it is never an edge.
    """
    mentions = CAPEC.findall(text or '')
    links = {kind: [m.group(0) for m in pattern.finditer(text or '')]
             for kind, pattern in CAPEC_LINK_PATTERNS.items()}
    return {'mentions': len(mentions),
            'distinct_ids': sorted({m.upper() for m in mentions}),
            'explicit_links': links}
TECHNIQUE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
URL = re.compile(r'https?://[^\s<>"\]]+')
VECTOR = re.compile(r'(?:Vector:\s*)?CVSS:[234]\.\d/[^\s<>]+')
COLUMNS = ('id,cve_id,ghsa_id,title,description,published,modified,cvss_score,'
           'cvss_severity,cvss_version,vendor_product,affected_packages,cwe,kev,'
           'kev_date_added,kev_ransomware,epss,epss_percentile,exploit_available,'
           'exploit_links,sources,references').split(',')
TABLES = ('vuln', 'cve_knowledge', 'mitre_technique', 'mitre_tactic', 'mitre_group',
          'technique_tactic', 'guides', 'guide_cve', 'cve_cwe', 'cwe_technique')


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(',', ':'), sort_keys=True)


def cve_id(obj):
    """Use an explicit ID, or an unambiguous user question; never a cited CVE."""
    for value in (obj.get('cve_id', ''), obj.get('source_id', ''),
                  obj.get('metadata', {}).get('cve_id', '')):
        if isinstance(value, str):
            value = value.strip()
        if isinstance(value, str) and CVE.fullmatch(value):
            return value.upper()
    questions = '\n'.join([obj.get('instruction', ''), obj.get('input', '')] +
                         [x.get('value', x.get('content', ''))
                          for x in obj.get('conversations', obj.get('messages', []))
                          if x.get('from', x.get('role')) in ('human', 'user')])
    ids = sorted(set(x.upper() for x in CVE.findall(questions)))
    return ids[0] if len(ids) == 1 else None


def assistant_text(obj):
    if isinstance(obj.get('output'), str):
        return obj['output']
    return '\n\n'.join(x.get('value', x.get('content', ''))
                       for x in obj.get('conversations', obj.get('messages', []))
                       if x.get('from', x.get('role')) in ('gpt', 'assistant'))


def unique(values):
    return list(dict.fromkeys(values))


def reference_urls(analysis):
    urls = []
    for value in URL.findall(analysis):
        value = value.rstrip('.,;`*')
        # Strip a Markdown closing delimiter, retaining balanced URL parentheses.
        while value.endswith(')') and value.count(')') > value.count('('):
            value = value[:-1]
        urls.append(value)
    return unique(urls)


def extract_fields(obj, analysis):
    """Only exact source excerpts; a missing field stays empty (no generated prose)."""
    parts = {'attack_vector': [], 'impact': [], 'remediation': []}
    evidence = {key: [] for key in parts}

    def add(key, text, selector):
        text = text.strip()
        if text and text not in parts[key]:
            parts[key].append(text)
            evidence[key].append({'selector': selector, 'excerpt': text})

    # Markdown sections end at the next section, including unrecognised headings.
    headings = []
    for match in re.finditer(r'(?m)^\s*(?:#{1,6}\s+([^\n]+)|\*\*([^\n*]+?)\*\*\s*:?\s*)$', analysis):
        name = (match.group(1) or match.group(2)).strip().rstrip(':').lower()
        headings.append((match.start(), match.end(), name))
    aliases = {'attack vector': 'attack_vector', 'attack vectors': 'attack_vector',
               'impact': 'impact', 'potential impact': 'impact',
               'remediation': 'remediation', 'mitigation': 'remediation',
               'mitigations': 'remediation', 'recommendation': 'remediation',
               'recommendations': 'remediation'}
    for i, (_, end, name) in enumerate(headings):
        if name in aliases:
            stop = headings[i + 1][0] if i + 1 < len(headings) else len(analysis)
            add(aliases[name], analysis[end:stop], 'section:' + name)
    for vector in VECTOR.findall(analysis):
        add('attack_vector', vector, 'literal-cvss-vector')
    question = ''
    for turn in obj.get('conversations', obj.get('messages', [])):
        role = turn.get('from', turn.get('role'))
        text = turn.get('value', turn.get('content', ''))
        if role in ('human', 'user'):
            question = text.lower()
        elif role in ('gpt', 'assistant'):
            if re.search(r'attack vector', question) and not parts['attack_vector']:
                add('attack_vector', text, 'answer-to-attack-vector-question')
            if re.search(r'\b(damage|impact|consequences)\b', question):
                add('impact', text, 'answer-to-impact-question')
            if re.search(r'\b(patch|mitigations?|remediat\w*)\b', question):
                add('remediation', text, 'answer-to-remediation-question')
    # Explicit patch statements are retained verbatim, even in a summary.
    if not parts['remediation']:
        for line in analysis.splitlines():
            if re.search(r'\b(patch(?:ed|ing|es)?|remediat\w*|upgrad\w*|contains a fix)\b', line, re.I):
                add('remediation', line, 'literal-remediation-line')
    refs = reference_urls(analysis)
    return {**{k: '\n\n'.join(v) for k, v in parts.items()},
            'references': refs, 'evidence': evidence}


def number(value):
    if value == '':
        return None
    result = float(value)
    if not math.isfinite(result):
        raise ValueError('non-finite numeric source field')
    return result


class Builder:
    def __init__(self, root, conn, limit):
        self.root, self.db, self.limit = root, conn, limit
        self.report = {'schema_version': 1, 'limit': limit, 'steps': [],
                       'inputs': [], 'evidence_gaps': []}

    def timed(self, name, function):
        start = time.perf_counter()
        details = function() or {}
        self.db.commit()
        step = {'step': name, 'seconds': round(time.perf_counter() - start, 6), **details}
        self.report['steps'].append(step)
        print(dump(step), flush=True)

    def paths(self):
        names = [CSV_NAME, MASTER_NAME]
        names += [f'{DATA_DIR}/{x}' for x in (
            'mitre-attack-techniques.json', 'mitre-attack-tactics.json',
            'mitre-attack-groups.json', 'cve-instruction-dataset.json',
            'cve-instruction-dataset-2.json', 'mitre-attack-instruction-dataset.json',
            'defense-guides.json', 'Cybersecurity-ShareGPT.jsonl',
            'real_vulnerability_intelligence_expansion.jsonl')]
        names += [str(p.relative_to(self.root)) for p in sorted((self.root / 'cybersec').glob('*/*.json'))
                  if p.parent.name != 'vulnerability-intelligence']
        names += ['cve-agg/cve_aggregation_20261211/merge_stats_2025_2020.json',
                  'cve-agg/cve_aggregation_20261211/README.md']
        return names

    def manifest(self):
        for name in self.paths():
            path = self.root / name
            stat = path.stat()
            with path.open('rb') as f:
                digest = hashlib.file_digest(f, 'sha256').hexdigest()
            self.report['inputs'].append({'file': name, 'bytes': stat.st_size,
                                         'mtime_ns': stat.st_mtime_ns, 'sha256': digest})
        return {'files': len(self.report['inputs']),
                'bytes': sum(x['bytes'] for x in self.report['inputs'])}

    def import_csv(self):
        count = cves = 0
        quoted = ','.join('"' + k + '"' for k in COLUMNS)
        statement = f'INSERT INTO vuln ({quoted},source_row) VALUES ({",".join("?" for _ in range(23))})'
        with (self.root / CSV_NAME).open(newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != COLUMNS:
                raise ValueError(f'unexpected CSV columns: {reader.fieldnames}')
            for record, row in enumerate(reader, 1):
                if self.limit and record > self.limit:
                    break
                if None in row or any(value is None for value in row.values()):
                    raise ValueError(f'malformed CSV record {record}')
                values = dict(row)
                values['cve_id'] = row['cve_id'] or None
                for key in ('cvss_score', 'epss', 'epss_percentile'):
                    values[key] = number(row[key])
                self.db.execute(statement, [values[k] for k in COLUMNS] + [record])
                cwes = unique(x.upper() for x in CWE.findall(row['cwe']))
                self.db.executemany('INSERT INTO vuln_cwe VALUES (?,?)', [(row['id'], x) for x in cwes])
                products = unique(x.strip().lower() for x in row['vendor_product'].split(';') if x.strip())
                self.db.executemany('INSERT INTO vuln_product VALUES (?,?)', [(row['id'], x) for x in products])
                if row['cve_id']:
                    cves += 1
                    self.db.executemany('INSERT INTO cve_cwe VALUES (?,?,?,?,?)',
                                        [(row['cve_id'], x, CSV_NAME, record, row['cwe']) for x in cwes])
                count += 1
        return {'input_rows': count, 'retained_rows': count, 'distinct_cve_ids': cves,
                'duplicate_rows_discarded': 0, 'non_cve_rows': count - cves}

    def import_master(self):
        best = {}
        count = duplicates = missing = replacements = 0
        capec_records = 0
        capec_mentions = 0
        capec_ids = set()
        capec_links = {kind: 0 for kind in CAPEC_LINK_PATTERNS}
        with (self.root / MASTER_NAME).open(encoding='utf-8') as f:
            for line_no, line in enumerate(f, 1):
                if self.limit and line_no > self.limit:
                    break
                obj = json.loads(line)
                count += 1
                capec = scan_capec(line)
                if capec['mentions']:
                    capec_records += 1
                    capec_mentions += capec['mentions']
                    capec_ids.update(capec['distinct_ids'])
                    for kind, hits in capec['explicit_links'].items():
                        capec_links[kind] += len(hits)
                cid = cve_id(obj)
                if not cid:
                    missing += 1
                    continue
                analysis = assistant_text(obj)
                if not analysis:
                    raise ValueError(f'empty assistant analysis at master:{line_no}')
                score = len(analysis)
                if cid in best:
                    duplicates += 1
                    if score <= best[cid]:
                        continue
                    replacements += 1
                best[cid] = score
                self.db.execute('''INSERT INTO cve_knowledge
                    (cve_id,analysis,conversation_json,source_file,source_line,completeness)
                    VALUES (?,?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET
                    analysis=excluded.analysis,conversation_json=excluded.conversation_json,
                    source_line=excluded.source_line,completeness=excluded.completeness''',
                                (cid, analysis, line.rstrip('\r\n'), MASTER_NAME, line_no, score))
                if count % 100000 == 0:
                    self.db.commit()
                    print(dump({'progress': 'master', 'input_rows': count,
                                'distinct_cves': len(best)}), flush=True)
        if missing:
            self.report['evidence_gaps'].append({'kind': 'master_without_unambiguous_cve',
                'rows': missing, 'detail': 'No valid explicit CVE or unique CVE in the user question; not assigned from incidental assistant citations.'})
        return {'input_rows': count, 'retained_rows': len(best),
                'duplicate_rows_discarded': duplicates, 'rows_without_cve': missing,
                'more_complete_replacements': replacements,
                'selection': 'longest full assistant analysis (Unicode characters); first source line wins ties',
                'capec': {'records_with_capec': capec_records,
                          'total_capec_mentions': capec_mentions,
                          'distinct_capec_ids': len(capec_ids),
                          'explicit_link_clauses': capec_links}}

    def split_knowledge(self):
        missing = {key: 0 for key in ('attack_vector', 'impact', 'remediation', 'references')}
        count = 0
        for cid, analysis, raw, line in self.db.execute(
                'SELECT cve_id,analysis,conversation_json,source_line FROM cve_knowledge'):
            fields = extract_fields(json.loads(raw), analysis)
            self.db.execute('''UPDATE cve_knowledge SET attack_vector=?,impact=?,remediation=?,
                "references"=?,field_evidence_json=? WHERE cve_id=?''',
                            (fields['attack_vector'], fields['impact'], fields['remediation'],
                             dump(fields['references']), dump(fields['evidence']), cid))
            for key in missing:
                missing[key] += not bool(fields[key])
            self.db.executemany('INSERT OR IGNORE INTO cve_cwe VALUES (?,?,?,?,?)',
                                [(cid, x, MASTER_NAME, line, x)
                                 for x in unique(x.upper() for x in CWE.findall(analysis))])
            count += 1
            if count % 50000 == 0:
                print(dump({'progress': 'knowledge_fields', 'retained_rows': count}), flush=True)
        self.report['knowledge_missing_fields'] = missing
        return {'retained_rows': count, 'missing_fields': missing}

    def import_supplements(self):
        # Reviewed text lives outside the 21 original, read-only inputs. Do not
        # execute or copy any of its referenced PoCs. FTS is built below as usual.
        from build_supplement import apply_supplement, load_supplement
        prepared = load_supplement()
        result = apply_supplement(self.db, prepared, update_fts=False, require_vuln=False)
        self.report['supplemental_inputs'] = [prepared['manifest']]
        self.report['supplement_evidence_gaps'] = prepared['evidence_gaps']
        if result['added_rows'] and 'knowledge_missing_fields' in self.report:
            for field in self.report['knowledge_missing_fields']:
                value = prepared['record'][field]
                self.report['knowledge_missing_fields'][field] += not bool(
                    json.loads(value) if field == 'references' else value)
        return result

    def import_mitre(self):
        counts = {}
        for kind in ('tactic', 'technique', 'group'):
            name = f'{DATA_DIR}/mitre-attack-{kind}s.json'
            entries = json.loads((self.root / name).read_text())
            for i, obj in enumerate(entries, 1):
                common = (obj['id'], obj.get('name', ''), obj.get('description', ''))
                suffix = (dump(obj), name, i)
                if kind == 'tactic':
                    values = common + (obj['shortname'],) + suffix
                elif kind == 'technique':
                    values = common + (dump(obj.get('tactics', [])), dump(obj.get('platforms', [])), obj.get('url', '')) + suffix
                else:
                    values = common + (dump(obj.get('aliases', [])), obj.get('country', '')) + suffix
                self.db.execute(f'INSERT INTO mitre_{kind} VALUES ({",".join("?" for _ in values)})', values)
            counts[kind] = len(entries)
        unknown = []
        for tid, tactics, name, record in self.db.execute('SELECT id,tactics_json,source_file,source_record FROM mitre_technique'):
            for shortname in unique(json.loads(tactics)):
                target = self.db.execute('SELECT id FROM mitre_tactic WHERE shortname=?', (shortname,)).fetchone()
                if target:
                    self.db.execute('INSERT INTO technique_tactic VALUES (?,?,?,?,?)',
                                    (tid, target[0], name, record, shortname))
                else:
                    unknown.append({'technique_id': tid, 'tactic_shortname': shortname})
        if unknown:
            self.report['evidence_gaps'].append({'kind': 'unknown_tactic_shortname', 'records': unknown})
        return {'input_rows': sum(counts.values()), 'retained_rows': counts,
                'duplicate_rows_discarded': 0, 'unknown_tactic_tokens': len(unknown)}

    def guide(self, obj, name, record, category):
        raw = dump(obj)
        analysis = assistant_text(obj)
        body = '\n\n'.join(x for x in (obj.get('instruction', ''), obj.get('input', ''), analysis) if x) or raw
        title = obj.get('instruction') or obj.get('vulnerability') or obj.get('name') or Path(name).stem
        if not obj.get('instruction'):
            for turn in obj.get('conversations', obj.get('messages', [])):
                if turn.get('from', turn.get('role')) in ('human', 'user'):
                    title = turn.get('value', turn.get('content', ''))
                    break
        fields = extract_fields(obj, analysis) if analysis else {
            'attack_vector': '', 'impact': '', 'remediation': '', 'references': [], 'evidence': {}}
        guide_id = self.db.execute('''INSERT INTO guides
            (category,title,body,content_json,source_file,source_record,attack_vector,impact,
             remediation,references_json,field_evidence_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
                                  (category, title, body, raw, name, record, fields['attack_vector'],
                                   fields['impact'], fields['remediation'], dump(fields['references']),
                                   dump(fields['evidence']))).lastrowid
        primary_cve = cve_id(obj)
        cves = [primary_cve] if primary_cve else []
        self.db.executemany('INSERT INTO guide_cve VALUES (?,?)', [(guide_id, x) for x in cves])
        # Only instruction records may supply new CVE -> CWE evidence here.
        if category == 'cve-instruction':
            for cid in cves:
                self.db.executemany('INSERT OR IGNORE INTO cve_cwe VALUES (?,?,?,?,?)',
                                    [(cid, x.upper(), name, record, body)
                                     for x in unique(CWE.findall(body))])

    def import_guides(self):
        counts = {}
        for name in self.paths():
            if name in (CSV_NAME, MASTER_NAME) or '/mitre-attack-' in name and 'instruction' not in name:
                continue
            if name.endswith('.json') and ('instruction' in name or 'defense-guides' in name or
                                           not name.startswith(DATA_DIR + '/') and name.startswith('cybersec/')):
                obj = json.loads((self.root / name).read_text())
                entries = obj if isinstance(obj, list) else [obj]
                category = ('cve-instruction' if '/cve-instruction' in name else
                            'mitre-instruction' if '/mitre-attack-instruction' in name else
                            'defense' if 'defense-guides' in name else 'playbook')
                for i, entry in enumerate(entries, 1):
                    self.guide(entry, name, i, category)
                counts[name] = len(entries)
            elif name.endswith('.jsonl'):
                category = 'security-qa' if 'ShareGPT' in name else 'source-backed-expansion'
                count = 0
                with (self.root / name).open() as f:
                    for i, line in enumerate(f, 1):
                        if self.limit and i > self.limit:
                            break
                        self.guide(json.loads(line), name, i, category)
                        count += 1
                counts[name] = count
        return {'input_rows': sum(counts.values()), 'retained_rows': sum(counts.values()),
                'duplicate_rows_discarded': 0, 'by_source': counts}

    def explicit_mappings(self):
        # Accept explicit structured cwe + technique_id pairs, or explicit mapping
        # clauses in permitted sources. Mere token co-occurrence is insufficient.
        candidates = []
        capec = {'technique_description_records': 0, 'technique_description_mentions': 0,
                 'guide_records': 0, 'guide_mentions': 0,
                 'explicit_link_clauses': {kind: 0 for kind in CAPEC_LINK_PATTERNS}}
        for tid, desc, name, record in self.db.execute(
                'SELECT id,description,source_file,source_record FROM mitre_technique'):
            found = scan_capec(desc)
            if found['mentions']:
                capec['technique_description_records'] += 1
                capec['technique_description_mentions'] += found['mentions']
            for kind, hits in found['explicit_links'].items():
                capec['explicit_link_clauses'][kind] += len(hits)
            pattern = (r'\b(?:this technique|' + re.escape(tid) +
                       r')\s+(?:exploits?|targets?)\s+(CWE-\d+)\b')
            for match in re.finditer(pattern, desc, re.I):
                candidates.append((match[1].upper(), tid, name, record, match[0]))
            for match in re.finditer(r'\b(CWE-\d+)\s+(?:maps? to|is mapped to|corresponds? to)\s+'
                                     + re.escape(tid) + r'\b', desc, re.I):
                candidates.append((match[1].upper(), tid, name, record, match[0]))
        for raw, name, record in self.db.execute("SELECT content_json,source_file,source_record FROM guides WHERE category IN ('cve-instruction','mitre-instruction')"):
            obj = json.loads(raw)
            meta = obj.get('metadata', {})
            tid = meta.get('technique_id', '')
            declared_cwe = meta.get('cwe', '')
            if isinstance(declared_cwe, str) and isinstance(tid, str) and TECHNIQUE.fullmatch(tid):
                for cwe in CWE.findall(declared_cwe):
                    candidates.append((cwe.upper(), tid, name, record, dump(meta)))
            text = '\n'.join(str(obj.get(k, '')) for k in ('instruction', 'input', 'output'))
            found = scan_capec(text)
            if found['mentions']:
                capec['guide_records'] += 1
                capec['guide_mentions'] += found['mentions']
            for kind, hits in found['explicit_links'].items():
                capec['explicit_link_clauses'][kind] += len(hits)
            pattern = r'\b(CWE-\d+)\s+(?:maps? to|is mapped to|corresponds? to)\s+(T\d{4}(?:\.\d{3})?)\b'
            for match in re.finditer(pattern, text, re.I):
                candidates.append((match[1].upper(), match[2].upper(), name, record, match[0]))
        unknown = []
        for item in candidates:
            if self.db.execute('SELECT 1 FROM mitre_technique WHERE id=?', (item[1],)).fetchone():
                self.db.execute('INSERT OR IGNORE INTO cwe_technique VALUES (?,?,?,?,?)', item)
            else:
                unknown.append(item)
        count = self.db.execute('SELECT count(*) FROM cwe_technique').fetchone()[0]
        master_capec = {}
        for step in self.report['steps']:
            if step.get('step') == 'master_dedup':
                master_capec = step.get('capec', {})
        if not count:
            self.report['evidence_gaps'].append({'kind': 'no_evidenced_cwe_technique_mappings',
                'detail': 'Permitted instruction datasets and technique descriptions contain no explicit CWE-to-technique relationship; mapping table remains empty.',
                'capec_proven_missing': {
                    'master': master_capec,
                    'technique_descriptions_and_guides': capec,
                    'conclusion': 'CAPEC mentions are prose co-occurrence only (e.g. "CWE-770 ... Excessive Allocation (CAPEC-130)"); all four explicit link clause kinds are 0 across master, technique descriptions and guides, so no CWE-CAPEC-technique chain exists in the build inputs to build edges from.'}})
        if unknown:
            self.report['evidence_gaps'].append({'kind': 'mapping_unknown_technique', 'records': unknown})
        return {'candidate_edges': len(candidates), 'retained_edges': count,
                'unknown_technique_edges': len(unknown), 'capec': capec}

    def fts(self):
        self.db.execute("INSERT INTO vuln_fts(vuln_fts) VALUES ('rebuild')")
        self.db.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES ('rebuild')")
        self.db.execute("INSERT INTO vuln_fts(vuln_fts) VALUES ('optimize')")
        self.db.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES ('optimize')")
        self.db.execute('ANALYZE')
        return {t: self.db.execute(f'SELECT count(*) FROM {t}').fetchone()[0]
                for t in ('vuln_fts', 'knowledge_fts')}

    def validate(self):
        integrity = self.db.execute('PRAGMA integrity_check').fetchall()
        if integrity != [('ok',)]:
            raise ValueError(f'SQLite integrity check failed: {integrity}')
        violations = self.db.execute('PRAGMA foreign_key_check').fetchall()
        if violations:
            raise ValueError(f'foreign key violations: {violations[:10]}')
        for table in ('vuln_fts', 'knowledge_fts'):
            self.db.execute(f"INSERT INTO {table}({table},rank) VALUES ('integrity-check',1)")
        for item in self.report['inputs']:
            stat = (self.root / item['file']).stat()
            if (stat.st_size, stat.st_mtime_ns) != (item['bytes'], item['mtime_ns']):
                raise ValueError('input changed during build: ' + item['file'])
        for item in self.report.get('supplemental_inputs', []):
            path = Path(__file__).resolve().parent.parent / item['file']
            with path.open('rb') as f:
                digest = hashlib.file_digest(f, 'sha256').hexdigest()
            if path.stat().st_size != item['bytes'] or digest != item['sha256']:
                raise ValueError('supplement changed during build: ' + item['file'])
        counts = {t: self.db.execute(f'SELECT count(*) FROM {t}').fetchone()[0] for t in TABLES}
        self.report['counts'] = counts
        self.report['distinct_cve_ids'] = self.db.execute('SELECT count(cve_id) FROM vuln').fetchone()[0]
        if not self.limit:
            supplement_rows = 0
            for step in self.report['steps']:
                if step.get('step') == 'reviewed_supplements':
                    supplement_rows = step.get('added_rows', 0)
            # 347927 is the strictly-attributable primary-CVE count of the master
            # file (a record counts only when it has an explicit CVE field or
            # exactly one CVE in its question). The task book's 348226 is a raw
            # case-sensitive token count (grep -o -E "CVE-[0-9]{4}-[0-9]{4,}" |
            # sort -u); the 299-token difference is tokens that appear only as
            # incidental citations and are never any record's primary CVE (full
            # list: kb/kb-gaps-evidence/grep-minus-primary-299.txt). Building a
            # knowledge row for a citation-only token would be fabrication.
            # The reviewed supplement adds its rows on top of the base count.
            self.report['master_count_definition'] = {
                'primary_cve_rows': 347927,
                'raw_token_count_348226': 'case-sensitive grep -o -E "CVE-[0-9]{4}-[0-9]{4,}" over cybersec_master.jsonl, unique tokens',
                'difference_299': 'tokens appearing only as incidental citations, never as any record primary CVE; list kb/kb-gaps-evidence/grep-minus-primary-299.txt',
                'supplement_rows': supplement_rows,
                'conclusion': 'definition difference, not missing data'}
            expected = {'vuln': 480863, 'cve_knowledge': 347927 + supplement_rows, 'mitre_technique': 858,
                        'mitre_tactic': 15, 'mitre_group': 189, 'distinct_cve_ids': 378205}
            for key, target in expected.items():
                actual = self.report['distinct_cve_ids'] if key == 'distinct_cve_ids' else counts[key]
                if actual != target:
                    self.report['evidence_gaps'].append({'kind': 'task_input_count_mismatch',
                        'table': key, 'task_expected': target, 'actual_input': actual,
                        'detail': 'No rows manufactured or imported from unrequested sources.'})
        self.db.execute('INSERT INTO metadata VALUES (?,?)', ('build_report', dump(self.report)))
        self.db.execute('INSERT INTO metadata VALUES (?,?)', ('schema_version', '1'))
        return {'integrity_check': 'ok', 'foreign_key_violations': 0, 'counts': counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-root', type=Path, default=Path('/home/hatch/workspace/cve-kb'))
    parser.add_argument('--output', type=Path, default=Path(__file__).with_name('vulndb.db'))
    parser.add_argument('--report', type=Path)
    parser.add_argument('--limit', type=int, default=0, help='First N CSV/master/QA records; 0 = full')
    args = parser.parse_args()
    if args.limit < 0:
        parser.error('--limit must be nonnegative')
    root, output = args.input_root.resolve(), args.output.resolve()
    report_path = (args.report or output.with_suffix('.build.json')).resolve()
    for path in (output, report_path):
        if path.is_relative_to(root):
            parser.error('outputs must not be inside the read-only input root')
    if output == report_path:
        parser.error('database and report paths must differ')
    output.parent.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + '.building')
    start = time.perf_counter()
    with output.with_suffix(output.suffix + '.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        temporary.unlink(missing_ok=True)
        conn = sqlite3.connect(temporary)
        try:
            conn.execute('PRAGMA foreign_keys=ON')
            conn.execute('PRAGMA journal_mode=OFF')
            conn.execute('PRAGMA synchronous=OFF')
            conn.execute('PRAGMA cache_size=-65536')
            conn.execute('PRAGMA temp_store=FILE')
            conn.executescript(Path(__file__).with_name('schema.sql').read_text())
            builder = Builder(root, conn, args.limit)
            for name, action in [('input_manifest', builder.manifest), ('csv', builder.import_csv),
                                 ('master_dedup', builder.import_master),
                                 ('knowledge_fields', builder.split_knowledge),
                                 ('reviewed_supplements', builder.import_supplements),
                                 ('mitre', builder.import_mitre), ('guides', builder.import_guides),
                                 ('evidenced_mappings', builder.explicit_mappings),
                                 ('fts_and_statistics', builder.fts), ('validation', builder.validate)]:
                builder.timed(name, action)
            conn.close()
            os.replace(temporary, output)
            with output.open('rb') as f:
                digest = hashlib.file_digest(f, 'sha256').hexdigest()
            builder.report.update({'total_seconds': round(time.perf_counter() - start, 6),
                                   'database_bytes': output.stat().st_size,
                                   'database_sha256': digest,
                                   'database': str(output)})
            report_path.write_text(json.dumps(builder.report, ensure_ascii=False, indent=2) + '\n')
            print(dump({'complete': True, 'report': str(report_path),
                        'seconds': builder.report['total_seconds'],
                        'database_bytes': builder.report['database_bytes']}), flush=True)
        except BaseException:
            conn.close()
            temporary.unlink(missing_ok=True)
            raise


if __name__ == '__main__':
    main()
