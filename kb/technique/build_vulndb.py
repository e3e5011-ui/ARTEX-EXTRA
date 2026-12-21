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
import shutil
import sqlite3
import time

from technique_notes import Supplement, extension_ddl, fingerprint

CSV_NAME = 'cve-agg/cve_aggregation_20261211/vulnerabilities_2020-2026_combined.csv'
DATA_DIR = 'cybersec/vulnerability-intelligence'
MASTER_NAME = f'{DATA_DIR}/cybersec_master.jsonl'
CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
CWE = re.compile(r'\bCWE-\d+\b', re.I)
TECHNIQUE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
URL = re.compile(r'https?://[^\s<>"\]]+')
VECTOR = re.compile(r'(?:Vector:\s*)?CVSS:[234]\.\d/[^\s<>]+')
COLUMNS = ('id,cve_id,ghsa_id,title,description,published,modified,cvss_score,'
           'cvss_severity,cvss_version,vendor_product,affected_packages,cwe,kev,'
           'kev_date_added,kev_ransomware,epss,epss_percentile,exploit_available,'
           'exploit_links,sources,references').split(',')
TABLES = ('vuln', 'cve_knowledge', 'mitre_technique', 'mitre_tactic', 'mitre_group',
          'technique_tactic', 'guides', 'guide_cve', 'cve_cwe', 'cwe_technique',
          'technique_notes')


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
    def __init__(self, root, conn, limit, supplement=None):
        self.root, self.db, self.limit = root, conn, limit
        self.supplement = supplement
        self.report = {'schema_version': 1, 'limit': limit, 'steps': [],
                       'inputs': [], 'supplemental_inputs': [], 'evidence_gaps': []}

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

    def supplemental_manifest(self):
        if self.supplement:
            self.supplement.verify_unchanged()
            self.report['supplemental_inputs'] = self.supplement.inputs
        return {'files': len(self.report['supplemental_inputs']),
                'bytes': sum(x['bytes'] for x in self.report['supplemental_inputs'])}

    def import_technique_notes(self):
        if not self.supplement:
            return {'input_rows': 0, 'retained_rows': 0}
        result = self.supplement.insert(self.db)
        self.db.execute('INSERT INTO metadata VALUES (?,?)', ('technique_notes_schema_version', '1'))
        return result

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
        with (self.root / MASTER_NAME).open(encoding='utf-8') as f:
            for line_no, line in enumerate(f, 1):
                if self.limit and line_no > self.limit:
                    break
                obj = json.loads(line)
                count += 1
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
                'selection': 'longest full assistant analysis (Unicode characters); first source line wins ties'}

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
        for tid, desc, name, record in self.db.execute(
                'SELECT id,description,source_file,source_record FROM mitre_technique'):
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
        if not count:
            self.report['evidence_gaps'].append({'kind': 'no_evidenced_cwe_technique_mappings',
                'detail': 'Permitted instruction datasets and technique descriptions contain no explicit CWE-to-technique relationship; mapping table remains empty.'})
        if unknown:
            self.report['evidence_gaps'].append({'kind': 'mapping_unknown_technique', 'records': unknown})
        return {'candidate_edges': len(candidates), 'retained_edges': count,
                'unknown_technique_edges': len(unknown)}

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
        if self.supplement:
            self.supplement.verify_unchanged()
        counts = {t: self.db.execute(f'SELECT count(*) FROM {t}').fetchone()[0] for t in TABLES}
        self.report['counts'] = counts
        self.report['distinct_cve_ids'] = self.db.execute('SELECT count(cve_id) FROM vuln').fetchone()[0]
        if not self.limit:
            expected = {'vuln': 480863, 'cve_knowledge': 348226, 'mitre_technique': 858,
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


def copy_static_database(base, temporary):
    """Clone a closed rollback-mode snapshot; never silently discard WAL data."""
    before = fingerprint(base, 'verified-core-database')
    source = sqlite3.connect(base.as_uri() + '?mode=ro', uri=True)
    try:
        source.execute('PRAGMA query_only=ON')
        if source.execute('PRAGMA journal_mode').fetchone()[0].lower() == 'wal':
            raise ValueError('base database must be a closed, non-WAL snapshot')
    finally:
        source.close()
    shutil.copyfile(base, temporary)
    copied = fingerprint(temporary, 'temporary-copy')
    if (copied['bytes'], copied['sha256']) != (before['bytes'], before['sha256']):
        raise ValueError('database copy does not match the source snapshot')
    if fingerprint(base, 'verified-core-database') != before:
        raise ValueError('base database changed while copying')
    return before


def supplement_copy(base, conn, builder, before):
    """Extend a verified byte copy; preserve core data and original build report."""
    source = sqlite3.connect(base.as_uri() + '?mode=ro', uri=True)
    try:
        source.execute('PRAGMA query_only=ON')
        if source.execute('PRAGMA user_version').fetchone()[0] != 1:
            raise ValueError('supplement copy requires core schema version 1')
        if source.execute("SELECT 1 FROM sqlite_master WHERE name='technique_notes'").fetchone():
            raise ValueError('base already has technique_notes; start from the verified core database')
        original_schema = source.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()
        original_metadata = source.execute('SELECT key,value FROM metadata ORDER BY key').fetchall()
        tables = [row[0] for row in source.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'metadata'")]
        counts = {name: source.execute('SELECT count(*) FROM "' + name.replace('"', '""') + '"').fetchone()[0]
                  for name in tables}
    finally:
        source.close()
    raw_report = next((value for key, value in original_metadata if key == 'build_report'), None)
    builder.report.update({'mode': 'supplement-copy', 'base_database': before,
                           'copy_method': 'byte copy of a closed non-WAL snapshot; full SHA-256 compared before opening the copy',
                           'inherited_original_input_count': len(json.loads(raw_report)['inputs']) if raw_report else None,
                           'inherited_build_report_sha256': hashlib.sha256(raw_report.encode()).hexdigest() if raw_report else None})
    conn.executescript(extension_ddl())
    builder.timed('supplemental_manifest', builder.supplemental_manifest)
    builder.timed('technique_notes', builder.import_technique_notes)

    def validate_copy():
        if conn.execute("PRAGMA integrity_check('technique_notes')").fetchall() != [('ok',)]:
            raise ValueError('technique_notes integrity check failed')
        violations = conn.execute("PRAGMA foreign_key_check('technique_notes')").fetchall()
        if violations:
            raise ValueError(f'technique note foreign key violations: {violations}')
        current_schema = conn.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE tbl_name<>'technique_notes' ORDER BY type,name").fetchall()
        if current_schema != original_schema:
            raise ValueError('core schema changed during supplement copy')
        for name, expected in counts.items():
            actual = conn.execute('SELECT count(*) FROM "' + name.replace('"', '""') + '"').fetchone()[0]
            if actual != expected:
                raise ValueError('core table count changed: ' + name)
        for key, value in original_metadata:
            if conn.execute('SELECT value FROM metadata WHERE key=?', (key,)).fetchone() != (value,):
                raise ValueError('original metadata changed: ' + key)
        builder.supplement.verify_unchanged()
        if fingerprint(base, 'verified-core-database') != before:
            raise ValueError('base database changed during supplement copy')
        builder.report['counts'] = {**{name: counts[name] for name in TABLES if name in counts},
                                    'technique_notes': conn.execute('SELECT count(*) FROM technique_notes').fetchone()[0]}
        builder.report['base_original_table_counts'] = counts
        return {'integrity_check': 'ok', 'integrity_scope': 'technique_notes table and its indexes only',
                'foreign_key_violations': 0, 'foreign_key_scope': 'technique_notes only',
                'core_table_counts_unchanged': True, 'core_schema_unchanged': True,
                'original_metadata_unchanged': True, 'base_sha256_unchanged': True,
                'full_database_integrity_repeated': False, 'counts': builder.report['counts']}
    builder.timed('supplement_validation', validate_copy)
    conn.execute('INSERT INTO metadata VALUES (?,?)', ('technique_notes_report', dump(builder.report)))
    conn.commit()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-root', type=Path, default=Path('/home/hatch/workspace/cve-kb'))
    parser.add_argument('--output', type=Path, default=Path(__file__).with_name('vulndb.db'))
    parser.add_argument('--report', type=Path)
    parser.add_argument('--limit', type=int, default=0, help='First N CSV/master/QA records; 0 = full')
    parser.add_argument('--technique-notes', type=Path, help='Explicit curated method supplement, separate from the original inputs')
    parser.add_argument('--technique-source-root', type=Path, help='Read-only root containing the pinned Markdown evidence')
    parser.add_argument('--base-database', type=Path, help='Read-only core-v1 DB to copy instead of rebuilding the original inputs')
    args = parser.parse_args()
    if args.limit < 0:
        parser.error('--limit must be nonnegative')
    if bool(args.technique_notes) != bool(args.technique_source_root):
        parser.error('--technique-notes and --technique-source-root must be provided together')
    if args.base_database and (not args.technique_notes or args.limit):
        parser.error('--base-database requires a technique supplement and does not accept --limit')
    root, output = args.input_root.resolve(), args.output.resolve()
    report_path = (args.report or output.with_suffix('.build.json')).resolve()
    temporary = output.with_suffix(output.suffix + '.building')
    lock_path = output.with_suffix(output.suffix + '.lock')
    artifacts = [path.resolve() for path in (output, report_path, temporary, lock_path)]
    if len(set(artifacts)) != len(artifacts):
        parser.error('database, report, temporary database and lock paths must differ')
    protected_roots = [root] + ([args.technique_source_root.resolve()] if args.technique_source_root else [])
    protected_files = [path.resolve() for path in (args.base_database, args.technique_notes) if path]
    for path in artifacts:
        if any(path.is_relative_to(directory) for directory in protected_roots):
            parser.error('outputs must not be inside a read-only input root')
        if any(path == protected or path.exists() and protected.exists() and os.path.samefile(path, protected)
               for protected in protected_files):
            parser.error('outputs must not overwrite the base database or supplement')
    supplement = Supplement(args.technique_notes, args.technique_source_root) if args.technique_notes else None
    output.parent.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    start = time.perf_counter()
    with lock_path.open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        temporary.unlink(missing_ok=True)
        conn = None
        try:
            base_manifest = copy_static_database(args.base_database.resolve(), temporary) if args.base_database else None
            conn = sqlite3.connect(temporary)
            conn.execute('PRAGMA foreign_keys=ON')
            # Only a disposable candidate is writable until validation/replace.
            conn.execute('PRAGMA journal_mode=OFF')
            conn.execute('PRAGMA synchronous=OFF')
            conn.execute('PRAGMA cache_size=-65536')
            conn.execute('PRAGMA temp_store=FILE')
            builder = Builder(root, conn, args.limit, supplement)
            if args.base_database:
                supplement_copy(args.base_database.resolve(), conn, builder, base_manifest)
            else:
                conn.executescript(Path(__file__).with_name('schema.sql').read_text())
                actions = [('input_manifest', builder.manifest),
                           ('supplemental_manifest', builder.supplemental_manifest),
                           ('csv', builder.import_csv), ('master_dedup', builder.import_master),
                           ('knowledge_fields', builder.split_knowledge),
                           ('mitre', builder.import_mitre), ('technique_notes', builder.import_technique_notes),
                           ('guides', builder.import_guides),
                           ('evidenced_mappings', builder.explicit_mappings),
                           ('fts_and_statistics', builder.fts), ('validation', builder.validate)]
                for name, action in actions:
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
            if conn is not None:
                conn.close()
            temporary.unlink(missing_ok=True)
            raise


if __name__ == '__main__':
    main()
