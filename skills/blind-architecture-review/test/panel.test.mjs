import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const skill = fileURLToPath(new URL('../', import.meta.url));
const example = name => JSON.parse(readFileSync(join(skill, 'examples', name + '.json')));
function run(t, change = () => {}, slot = null, transform = x => x) {
  const plan = example('plan'), cards = example('cards');
  change(plan, cards, cards.cards[0]);
  const cwd = mkdtempSync(join(tmpdir(), 'blind-panel-'));
  t.after(() => rmSync(cwd, {recursive:true, force:true}));
  const files = [JSON.stringify(plan), transform(JSON.stringify(cards))];
  for (const [i, text] of files.entries()) writeFileSync(join(cwd, i + '.json'), text);
  const args = slot ? ['assign', '0.json', slot] : ['score', '0.json', '1.json'];
  const r = spawnSync(process.execPath, [join(skill, 'scripts/panel.mjs'), ...args], {cwd,encoding:'utf8'});
  for (const [i, text] of files.entries()) assert.equal(readFileSync(join(cwd,i+'.json'),'utf8'),text);
  assert.doesNotMatch(r.stdout + r.stderr, /PRIVATE_CANARY/);
  return r;
}
test('single prompt with stable plan ID and no peer material', t => {
  const r = run(t, undefined, 'A');
  assert.equal(r.status, 0);
  assert.ok(r.stdout.includes(example('cards').cards[0].planHash));
  assert.match(r.stdout,/Message state transitions/);
  assert.doesNotMatch(r.stdout,/torn-write|Evidence durability|Retry costs/);
});
test('missing is distinct from zero, no notes echoed', t => {
  const r = run(t, (_, b, a) => a.marks.validity[1] = 'PRIVATE_CANARY');
  assert.equal(r.status, 2);
  assert.deepEqual(JSON.parse(r.stdout).scores.map(x=>x.score),[10,null]);
});
test('zero and maximum, independent of response order', t => {
  const r = run(t, (_, b, a) => {
    const other = structuredClone(a);
    other.id = 'B';
    for (const mark of Object.values(other.marks)) mark[0] = 0;
    for (const mark of Object.values(a.marks)) mark[0] = 2;
    b.cards.unshift(other);
  });
  assert.equal(r.status, 0);
  assert.deepEqual(JSON.parse(r.stdout).scores.map(x=>x.score),[12,0]);
});
for (const [name, change] of Object.entries({
  duplicateSlot: p => p.assignments.push(p.assignments[0]),
  changedAssignment: p => p.assignments[0].cases.push('new'),
  oldSnapshot: (_, b) => b.snapshot = 'old',
  extraField: p => p.key = 'PRIVATE_CANARY',
  duplicateCard: (_, b, a) => b.cards.push(a),
  wrongSlot: (_, b, a) => a.id = 'other',
  prediction: (_, b, a) => a.stage = 'first',
  missingDimension: (_, b, a) => delete a.marks.validity,
  invalidMark: (_, b, a) => a.marks.failure[0] = 3,
  missingReason: (_, b, a) => a.marks.failure[1] = ' ',
})) test('reject ' + name, t => assert.equal(run(t, change).status, 1));
test('require common case before dispatch', t => {
  assert.equal(run(t, p => p.assignments[0].cases = ['other'], 'A').status, 1);
});
test('reject duplicate JSON keys', t => {
  assert.equal(run(t, undefined, null, s => s.replace('"id":','"id":"B","id":')).status,1);
});
test('do not dispatch a template snapshot', t => {
  assert.equal(run(t, p => p.snapshot = 'template-replace-before-dispatch', 'A').status, 1);
});
test('reject calibration-only assignments', t => {
  assert.equal(run(t, p => p.assignments[0].cases = ['restart'], 'A').status, 1);
});
