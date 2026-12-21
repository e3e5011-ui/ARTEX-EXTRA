PRAGMA user_version = 1;
CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE vuln (
    id TEXT PRIMARY KEY NOT NULL,
    cve_id TEXT,
    ghsa_id TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
    published TEXT NOT NULL, modified TEXT NOT NULL,
    cvss_score REAL, cvss_severity TEXT NOT NULL, cvss_version TEXT NOT NULL,
    vendor_product TEXT NOT NULL, affected_packages TEXT NOT NULL, cwe TEXT NOT NULL,
    kev TEXT NOT NULL CHECK (kev IN ('yes', 'no')),
    kev_date_added TEXT NOT NULL, kev_ransomware TEXT NOT NULL,
    epss REAL, epss_percentile REAL,
    exploit_available TEXT NOT NULL CHECK (exploit_available IN ('yes', 'no')),
    exploit_links TEXT NOT NULL, sources TEXT NOT NULL, "references" TEXT NOT NULL,
    source_row INTEGER NOT NULL
);
CREATE UNIQUE INDEX vuln_cve_id ON vuln(cve_id);
CREATE INDEX vuln_cvss_score ON vuln(cvss_score);
CREATE INDEX vuln_cwe_index ON vuln(cwe);
CREATE INDEX vuln_kev ON vuln(kev);
CREATE INDEX vuln_epss ON vuln(epss);
CREATE INDEX vuln_published ON vuln(published);
CREATE INDEX vuln_vendor_product ON vuln(vendor_product);
CREATE TABLE vuln_cwe (
    vuln_id TEXT NOT NULL REFERENCES vuln(id), cwe TEXT NOT NULL,
    PRIMARY KEY (vuln_id, cwe)
);
CREATE INDEX vuln_cwe_reverse ON vuln_cwe(cwe, vuln_id);
CREATE TABLE vuln_product (
    vuln_id TEXT NOT NULL REFERENCES vuln(id), product TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY (vuln_id, product)
);
CREATE INDEX vuln_product_reverse ON vuln_product(product, vuln_id);
CREATE TABLE cve_knowledge (
    cve_id TEXT PRIMARY KEY NOT NULL, analysis TEXT NOT NULL,
    attack_vector TEXT NOT NULL DEFAULT '', impact TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '', "references" TEXT NOT NULL DEFAULT '[]',
    conversation_json TEXT NOT NULL, source_file TEXT NOT NULL,
    source_line INTEGER NOT NULL, completeness INTEGER NOT NULL,
    field_evidence_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE mitre_technique (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
    tactics_json TEXT NOT NULL, platforms_json TEXT NOT NULL, url TEXT NOT NULL,
    content_json TEXT NOT NULL, source_file TEXT NOT NULL, source_record INTEGER NOT NULL
);
-- BEGIN technique_notes extension v1 (additive to core schema v1)
CREATE TABLE technique_notes (
    technique_id TEXT PRIMARY KEY NOT NULL REFERENCES mitre_technique(id),
    title TEXT NOT NULL, mechanism_summary TEXT NOT NULL, edr_evasion TEXT NOT NULL,
    modes_json TEXT NOT NULL CHECK (json_valid(modes_json) AND json_type(modes_json) = 'array'),
    prerequisites TEXT NOT NULL, example TEXT NOT NULL, limitations TEXT NOT NULL,
    mapping_evidence TEXT NOT NULL,
    sources_json TEXT NOT NULL CHECK (json_valid(sources_json) AND json_type(sources_json) = 'array'),
    field_evidence_json TEXT NOT NULL CHECK (json_valid(field_evidence_json) AND json_type(field_evidence_json) = 'object'),
    source_file TEXT NOT NULL, source_record INTEGER NOT NULL CHECK (source_record > 0)
);
-- END technique_notes extension v1
CREATE TABLE mitre_tactic (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
    shortname TEXT NOT NULL UNIQUE, content_json TEXT NOT NULL,
    source_file TEXT NOT NULL, source_record INTEGER NOT NULL
);
CREATE TABLE mitre_group (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
    aliases_json TEXT NOT NULL, country TEXT NOT NULL, content_json TEXT NOT NULL,
    source_file TEXT NOT NULL, source_record INTEGER NOT NULL
);
CREATE TABLE technique_tactic (
    technique_id TEXT NOT NULL REFERENCES mitre_technique(id),
    tactic_id TEXT NOT NULL REFERENCES mitre_tactic(id),
    source_file TEXT NOT NULL, source_record INTEGER NOT NULL, evidence TEXT NOT NULL,
    PRIMARY KEY (technique_id, tactic_id)
);
CREATE TABLE guides (
    id INTEGER PRIMARY KEY, category TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
    content_json TEXT NOT NULL, source_file TEXT NOT NULL, source_record INTEGER NOT NULL,
    attack_vector TEXT NOT NULL, impact TEXT NOT NULL, remediation TEXT NOT NULL,
    references_json TEXT NOT NULL, field_evidence_json TEXT NOT NULL,
    UNIQUE (source_file, source_record)
);
CREATE TABLE guide_cve (
    guide_id INTEGER NOT NULL REFERENCES guides(id), cve_id TEXT NOT NULL,
    PRIMARY KEY (guide_id, cve_id)
);
CREATE INDEX guide_cve_reverse ON guide_cve(cve_id, guide_id);
CREATE TABLE cve_cwe (
    cve_id TEXT NOT NULL, cwe TEXT NOT NULL, source_file TEXT NOT NULL,
    source_record INTEGER NOT NULL, evidence TEXT NOT NULL,
    PRIMARY KEY (cve_id, cwe, source_file, source_record)
);
CREATE INDEX cve_cwe_reverse ON cve_cwe(cwe, cve_id);
CREATE TABLE cwe_technique (
    cwe TEXT NOT NULL, technique_id TEXT NOT NULL REFERENCES mitre_technique(id),
    source_file TEXT NOT NULL, source_record INTEGER NOT NULL, evidence TEXT NOT NULL,
    PRIMARY KEY (cwe, technique_id, source_file, source_record)
);
CREATE VIRTUAL TABLE vuln_fts USING fts5(
    title, description, content='vuln', content_rowid='rowid', tokenize='unicode61'
);
CREATE VIRTUAL TABLE knowledge_fts USING fts5(
    analysis, content='cve_knowledge', content_rowid='rowid', tokenize='unicode61'
);
