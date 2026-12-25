#!/usr/bin/env node
// sq-lint — lint vendor security questionnaire answers before you send them.
// Zero dependencies. Node 20+.
//
// Usage:
//   node sq-lint.mjs answers.csv
//   node sq-lint.mjs answers.json --json
//   node sq-lint.mjs answers.csv --min-words 20
//
// Input CSV needs a header row with at least: question,answer (optional: id)
// Input JSON: [{"id":"Q1","question":"...","answer":"..."}]

import { readFileSync } from "node:fs";

const VAGUE_PHRASES = [
  "take security seriously",
  "take security very seriously",
  "industry standard",
  "industry-standard",
  "industry best practice",
  "best practices",
  "world class",
  "world-class",
  "state of the art",
  "state-of-the-art",
  "robust security",
  "strong authentication practices",
  "various measures",
  "appropriate measures",
  "appropriate security measures",
  "reasonable security",
  "bank-level security",
  "military grade",
  "cutting edge",
  "cutting-edge",
  "fully compliant",
  "fully secure",
];

const EVIDENCE_CUES = [
  "evidence",
  "attach",
  "attached",
  "screenshot",
  "export",
  "policy",
  "policy section",
  "log",
  "logs",
  "report",
  "config",
  "configuration",
  "diagram",
  "ticket",
  "dashboard",
  "audit",
  "certificate",
  "attestation",
  "runbook",
  "register",
  "matrix",
];

const ABSOLUTE_CUES = ["100%", "never", "always", "zero risk", "impossible"];

const CERT_PATTERNS = [/soc\s*2/i, /iso[\s/-]*(?:iec\s*)?27001/i, /hipaa/i, /pci[\s-]*dss/i, /gdpr/i];

const DATE_RE = /\b(20\d{2})\b|\bQ[1-4]\b|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+20\d{2}\b/i;

const NUMBER_RE = /\b\d+(?:\.\d+)?\s*(?:%|percent|days?|hours?|minutes?|months?|years?|tb|gb|mb|k|ms|s\b)/i;

const RULES = {
  R001: { sev: "error", name: "TOO_SHORT", hint: "Answer is a stub. Use the four-part format: objective, current state, evidence, gap." },
  R002: { sev: "error", name: "VAGUE_CLAIM", hint: "Replace marketing language with a named technology, scope, and owner." },
  R003: { sev: "error", name: "NO_EVIDENCE", hint: "Name the artifact a reviewer could attach: config export, policy section, screenshot, log." },
  R004: { sev: "error", name: "BOOLEAN_ONLY", hint: "\"Yes\" alone is not an answer. Follow with how, scope, and evidence." },
  R005: { sev: "warn", name: "NA_UNJUSTIFIED", hint: "N/A needs a reason and an owner; otherwise reviewers reopen it." },
  R006: { sev: "warn", name: "ABSOLUTE_CLAIM", hint: "Absolute wording invites you to prove a negative. Say what is true and scoped." },
  R007: { sev: "warn", name: "CERT_CLAIM_NO_DATE", hint: "Certification or framework claims need a report date or an audit window." },
  R008: { sev: "warn", name: "ENCRYPTION_UNSPECIFIED", hint: "Name the algorithm, the layer (at rest / in transit), and who holds keys." },
  R009: { sev: "warn", name: "GAP_UNDATED", hint: "A gap needs an owner and a date; a dated gap reads as maturity." },
  R010: { sev: "warn", name: "DUPLICATE_ANSWER", hint: "Identical answers across different questions read as copy-paste boilerplate." },
  R011: { sev: "warn", name: "NO_NUMBER", hint: "Frequency, retention, and recovery answers should carry a number (days, hours, months)." },
};

function normalize(s) {
  return String(s || "")
    .toLowerCase()
    .replace(/[\s\u00a0]+/g, " ")
    .replace(/[“”"'`]/g, "")
    .trim();
}

function wordCount(s) {
  const t = String(s || "").trim();
  if (!t) return 0;
  return t.split(/\s+/).filter(Boolean).length;
}

function parseCSV(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  const src = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inQuotes) {
      if (c === '"') {
        if (src[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += c;
      }
    } else if (c === '"') {
      inQuotes = true;
    } else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && src[i + 1] === "\n") i++;
      row.push(field);
      field = "";
      if (row.length > 1 || row[0].trim() !== "") rows.push(row);
      row = [];
    } else {
      field += c;
    }
  }
  row.push(field);
  if (row.length > 1 || row[0].trim() !== "") rows.push(row);
  return rows;
}

function loadInput(path) {
  const raw = readFileSync(path, "utf8");
  const trimmed = raw.trimStart();
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    const data = JSON.parse(raw);
    const arr = Array.isArray(data) ? data : data.answers || data.rows || [];
    return arr.map((r, i) => ({
      id: String(r.id ?? `Q${i + 1}`),
      question: String(r.question ?? ""),
      answer: String(r.answer ?? ""),
    }));
  }
  const rows = parseCSV(raw);
  if (!rows.length) return [];
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const qi = header.indexOf("question");
  const ai = header.indexOf("answer");
  const ii = header.indexOf("id");
  if (qi === -1 || ai === -1) {
    throw new Error('CSV must have a header row with "question" and "answer" columns (a optional "id" column).');
  }
  return rows.slice(1).map((r, i) => {
    const id = ii !== -1 ? String(r[ii] ?? `Q${i + 1}`) : `Q${i + 1}`;
    return { id: id || `Q${i + 1}`, question: String(r[qi] ?? "").trim(), answer: String(r[ai] ?? "").trim() };
  });
}

function lintRows(rows, opts = {}) {
  const minWords = opts.minWords ?? 18;
  const findings = [];
  const seenAnswers = new Map();

  rows.forEach((row) => {
    const answer = row.answer ?? "";
    const lower = normalize(answer);
    const words = wordCount(answer);
    const add = (code, detail) => {
      findings.push({ id: row.id, code, sev: RULES[code].sev, rule: RULES[code].name, detail, hint: RULES[code].hint });
    };

    const isNA = /^(n\/?a|not applicable|none|none\.|no\.|no)$/i.test(answer.trim());
    if (isNA) {
      add("R005", "Answer is N/A with no justification.");
      return;
    }
    if (/^(yes|no|partially|partial|true|false)[.!\s]*$/i.test(answer.trim())) {
      add("R004", `Answer is a bare "${answer.trim()}".`);
      return;
    }
    if (words < minWords) {
      add("R001", `${words} words (minimum ${minWords}).`);
    }
    const matched = VAGUE_PHRASES.filter((p) => lower.includes(p));
    for (const p of matched) {
      if (matched.some((other) => other !== p && other.length > p.length && (other.includes(p) || other + "s" === p || (other + "s").includes(p)))) continue;
      add("R002", `Contains vague phrase "${p}".`);
    }
    if (!EVIDENCE_CUES.some((cue) => lower.includes(cue))) {
      add("R003", "No evidence artifact named.");
    }
    for (const a of ABSOLUTE_CUES) {
      if (lower.includes(a)) add("R006", `Absolute claim "${a}".`);
    }
    if (CERT_PATTERNS.some((re) => re.test(lower)) && !DATE_RE.test(answer)) {
      add("R007", "Framework or certification mentioned with no date or audit window.");
    }
    if (/encrypt/.test(lower) && !/(aes|chacha|tls|ssl|kms|hsm|pgp|sse|rsa|256|1\.2|1\.3)/.test(lower)) {
      add("R008", "Mentions encryption but names no cipher, protocol, or key custodian.");
    }
    if (/\b(not yet|in progress|in-progress|planned|plan to|roadmap|no formal)\b/.test(lower) && !DATE_RE.test(answer)) {
      add("R009", "Acknowledges a gap with no owner or date.");
    }
    if (words >= 40 && !NUMBER_RE.test(answer)) {
      add("R011", "Detailed answer with no frequency, retention, or duration figure.");
    }

    const key = lower.replace(/[^a-z0-9 ]/g, "");
    if (key.length > 40) {
      const prev = seenAnswers.get(key);
      if (prev) add("R010", `Identical to ${prev}.`);
      else seenAnswers.set(key, row.id);
    }
  });

  return findings;
}

function summarize(rows, findings) {
  const errors = findings.filter((f) => f.sev === "error").length;
  const warns = findings.filter((f) => f.sev === "warn").length;
  return { answers: rows.length, errors, warnings: warns, findings };
}

function main() {
  const args = process.argv.slice(2);
  if (!args.length || args.includes("--help") || args.includes("-h")) {
    console.log(`sq-lint — lint vendor security questionnaire answers before sending

Usage:
  node sq-lint.mjs <answers.csv|answers.json> [--json] [--min-words 18]

Rules:
${Object.entries(RULES)
  .map(([id, r]) => `  ${id} ${r.sev.toUpperCase().padEnd(5)} ${r.name}`)
  .join("\n")}

Exit codes: 0 = no errors, 1 = at least one error, 2 = usage or parse problem.`);
    process.exit(0);
  }

  const file = args.find((a) => !a.startsWith("--"));
  const asJson = args.includes("--json");
  const mwIdx = args.indexOf("--min-words");
  const minWords = mwIdx !== -1 ? Number(args[mwIdx + 1]) : undefined;
  if (!file) {
    console.error("sq-lint: no input file given");
    process.exit(2);
  }

  let rows;
  try {
    rows = loadInput(file);
  } catch (err) {
    console.error(`sq-lint: ${err.message}`);
    process.exit(2);
  }

  const findings = lintRows(rows, { minWords });
  const summary = summarize(rows, findings);

  if (asJson) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    if (!findings.length) {
      console.log(`sq-lint: ${rows.length} answers, 0 findings. Ready to send.`);
    } else {
      let currentId = null;
      for (const f of findings) {
        if (f.id !== currentId) {
          currentId = f.id;
          console.log(`\n[${f.id}]`);
        }
        console.log(`  ${f.sev === "error" ? "ERROR" : "warn "} ${f.code} ${f.rule}: ${f.detail}`);
        console.log(`        fix: ${f.hint}`);
      }
      console.log(`\nsq-lint: ${summary.answers} answers, ${summary.errors} error(s), ${summary.warnings} warning(s).`);
      if (summary.errors > 0) {
        console.log("Tip: Need 80 pre-linted, audit-grade SOC 2 / SIG Lite / ISO 27001 answers (CSV + Playbook, $1 early-adopter pack)? https://www.tivokit.com/packs/vendor-security-answer-library");
      }
    }
  }
  process.exit(summary.errors > 0 ? 1 : 0);
}

main();
