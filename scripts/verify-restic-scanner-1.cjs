'use strict';
// Test-only verifier for one fixed public selection. Never executes its source.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const cp = require('node:child_process');
const output = path.resolve(process.argv[2] || '');
const repo = path.resolve(__dirname, '..');
const fail = () => { throw new Error('fixed restic acceptance unavailable or inconsistent'); };
if (!output.startsWith(path.join(repo, 'pqcscan-output') + path.sep) || !fs.lstatSync(output).isDirectory() || fs.lstatSync(output).isSymbolicLink()) fail();
const read = p => { const stat=fs.lstatSync(p); if (!stat.isFile() || stat.isSymbolicLink() || stat.size>16*1024*1024) fail(); return fs.readFileSync(p,'utf8'); };
const parse = body => { try { return JSON.parse(body); } catch { fail(); } };
const baseline=parse(read(path.join(repo,'internal/scanquality/testdata/restic_source_observed.json')));
const ledger=parse(read(path.join(repo,'internal/scanquality/testdata/restic_scanner_1_expected.json')));
const key=f=>`${f.location.file}:${f.location.line}:${f.rule_id}`;
const oldKeys=baseline.findings.map(f=>`${f.file}:${f.line}:${f.rule_id}`).sort();
const wanted=ledger.sites.map(s=>`${s.file}:${s.line}:${s.rule_id}`).sort();
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const expected=new Map(ledger.sites.map(s=>[`${s.file}:${s.line}:${s.rule_id}`,s]));
let canonical;
const runs=[];
for(const mode of ['native','non-cgo']) for(const pass of [1,2]) {
  const dir=path.join(output,`${mode}-${pass}`);
  const body=read(path.join(dir,'report.json'));
  const html=read(path.join(dir,'report.html'));
  if(/-----BEGIN [^-]*PRIVATE KEY-----|PQC_RESTIC_ARGUMENT_CANARY/.test(body+html)) fail();
  const r=parse(body);
  const roles=parse(read(path.join(dir,'source-roles.json')));
  const paths=parse(read(path.join(dir,'coverage-paths.json')));
  if(r.schema_version!=='1.5.0'||r.findings.length!==59||r.classical_posture.summary.RED!==7||r.readiness_status!=='GRAY'||!same(r.coverage,baseline.coverage)||roles.go_test_source_count!==28||roles.unresolved_count!==31) fail();
  const old=r.findings.filter(f=>!expected.has(key(f)));
  const added=r.findings.filter(f=>expected.has(key(f)));
  if(!same(old.map(key).sort(),oldKeys)||!same(added.map(key).sort(),wanted)||new Set(r.findings.map(f=>f.id)).size!==59) fail();
  for(const f of added) {
    const s=expected.get(key(f));
    if(f.detector!=='go-ast-v7'||f.status!=='GRAY'||f.quantum_risk!==false||f.classical_security.status!=='GRAY'||f.cryptographic_parameters.operation!==s.operation||f.cryptographic_parameters.operation_confidence!==s.confidence||f.cryptographic_parameters.key_size_bits||f.cryptographic_parameters.estimated_security_strength_bits||f.semantic_facts.length!==1||!f.semantic_facts[0].startsWith(s.method+'(<opaque>)')) fail();
  }
  for(const f of old) { const b=baseline.findings.find(x=>`${x.file}:${x.line}:${x.rule_id}`===key(f)); if(f.detector!==b.detector) fail(); }
  const projection={findings:r.findings,coverage:r.coverage,summary:r.summary,assessment:r.assessment,pqc:r.readiness_status,classical:r.classical_posture,standards:r.standards_compliance,cbom:r.cbom,roleEntries:roles.entries,coveragePaths:paths};
  if(canonical&&!same(projection,canonical)) fail(); canonical=projection;
  for(const name of ['report.json','report.html','source-roles.json','coverage-paths.json']) {if((fs.statSync(path.join(dir,name)).mode&0o777)!==0o600) fail();}
  runs.push({mode,pass,findings:59,matched_new:23,missed_new:0,extra_new:0,baseline_preserved:36});
}
const summary={schema_version:'1.0.0',milestone:'RESTIC-SCANNER-1',source_commit:cp.execFileSync('git',['rev-parse','HEAD'],{cwd:repo,encoding:'utf8'}).trim(),working_tree_dirty:cp.execFileSync('git',['status','--porcelain'],{cwd:repo,encoding:'utf8'}).trim()!=='',specimen_commit:ledger.commit,snapshot_sha256:ledger.snapshot_sha256,ledger_sha256:crypto.createHash('sha256').update(read(path.join(repo,'internal/scanquality/testdata/restic_scanner_1_expected.json'))).digest('hex'),before:{meaning:'frozen historical scanner observations, not a regenerated runtime report',findings:36,matched_new:0},after:{findings:59,matched_new:23,missed_new:0,extra_new:0,red:7,gray_pqc:true},runs,scope:ledger.scope,review:'author-run acceptance; final non-author review separate; not production qualification'};
fs.writeFileSync(path.join(output,'comparison.json'),JSON.stringify(summary,null,2)+'\n',{flag:'wx',mode:0o600});
fs.writeFileSync(path.join(output,'comparison.html'),'<!doctype html><html lang="en"><meta charset="utf-8"><title>Restic scanner comparison</title><h1>RESTIC-SCANNER-1</h1><p>Fixed public-source regression, not production qualification or a restic security verdict.</p><table><tr><th>Metric</th><th>Historical baseline</th><th>Current paired runs</th></tr><tr><td>Findings</td><td>36</td><td>59</td></tr><tr><td>Fixed gap sites matched</td><td>0 / 23</td><td>23 / 23</td></tr><tr><td>Classical RED</td><td>7</td><td>7</td></tr><tr><td>PQC readiness</td><td>GRAY</td><td>GRAY</td></tr></table><p>544 discovered / 540 scanned; four skipped. New calls: scrypt 1, Poly1305 2, SHA-256 19, OpenPGP 1. Constructors are not computations. Source labels are not production exemptions.</p><p>Before is the retained observation checkpoint, not a rebuilt old binary. Native and non-cgo each ran twice with equal canonical evidence. See comparison.json and the four private report folders for exact evidence. Review and CI remain separate.</p></html>',{flag:'wx',mode:0o600});
process.stdout.write('Fixed restic acceptance passed: baseline 36 retained; 23/23 gap sites; no missed/extra gap sites; four equal runs; RED 7 and PQC GRAY.\n');
