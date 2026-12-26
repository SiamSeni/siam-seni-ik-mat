import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import worker from '../src/worker.js';

// Run the Worker against a disposable local database. No Cloudflare credentials required.
const sqlite = new DatabaseSync(':memory:');
const env = { DB: {
  prepare(sql) {
    return {
      args: [],
      bind(...args) { this.args = args; return this; },
      first() { return sqlite.prepare(sql).get(...this.args); },
      all() { return { results: sqlite.prepare(sql).all(...this.args) }; },
      run() {
        const { changes, lastInsertRowid } = sqlite.prepare(sql).run(...this.args);
        return { meta: { changes, last_row_id: lastInsertRowid } };
      }
    };
  },
  batch(statements) {
    sqlite.exec('BEGIN');
    try {
      const results = statements.map(statement => statement.all());
      sqlite.exec('COMMIT');
      return Promise.resolve(results);
    } catch (err) {
      sqlite.exec('ROLLBACK');
      return Promise.reject(err);
    }
  }
} };
const origin = 'https://test.invalid';
async function request(path, cookie, body) {
  const response = await worker.fetch(new Request(origin + '/api/' + path, {
    method: body ? (path === 'data' ? 'PUT' : 'POST') : 'GET',
    headers: { origin, cookie, 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  }), env);
  return { status: response.status, cookie: response.headers.get('set-cookie')?.split(';')[0], ...await response.json() };
}

const password = crypto.randomUUID();
const admin = (await request('setup', '', { name: 'Test admin', username: 'owner', password })).cookie;
await request('users', admin, { name: 'Test staff', username: 'staff', password });
const staff = (await request('login', '', { username: 'staff', password })).cookie;
const date = '2000-01-03', time = '14:00', week = date;
const state = {
  temps: [{ id: 't', date, time, value: '3' }, { date, time, value: '4' }],
  receipts: [{ id: 'r', date, time, product: 'Melk' }],
  cooling: [{ id: 'cool', date, time, product: 'Suppe' }],
  deviations: [{ id: 'av', date, time, status: 'open' }],
  controls: [{ id: 'c', marks: [{ date, time }] }],
  controlLog: [{ id: 'cl', date, time, controlId: 'c', note: 'OK' }],
  cleaning: [{ id: 'd', marks: [{ date, time }] }],
  cleaningLog: [{ id: 'dl', date, time, cleaningId: 'd', title: 'Bord' }],
  weeklyCleaning: [{ id: 'w', marks: [{ date, time, week }] }],
  weeklyCleaningLog: [{ id: 'wl', date, time, week, weeklyCleaningId: 'w', title: 'Hyller' }]
};
const save = (cookie, state, expectedRevision, intent) => request('data', cookie, { state, expectedRevision, intent });

test('staff can add registrations and read them', async () => {
  assert.equal((await save(staff, state, 0)).status, 200);
  assert.deepEqual((await request('data', staff)).state, state);
});
test('staff cannot change, delete or shadow existing records in a normal sync', async () => {
  for (const key of ['temps', 'receipts', 'cooling', 'deviations', 'controlLog', 'cleaningLog', 'weeklyCleaningLog']) {
    for (const change of [
      rows => { rows[0].time = '21:15'; },
      rows => rows.shift(),
      rows => rows.push({ ...rows[0], time: '09:00' })
    ]) {
      const draft = structuredClone(state);
      change(draft[key]);
      assert.equal((await save(staff, draft, 1)).status, 403, key);
    }
  }
  const draft = structuredClone(state);
  draft.temps[1].value = '12';
  assert.equal((await save(staff, draft, 1)).status, 403, 'legacy record without ID');
  assert.equal((await save(staff, state, 1, 'edit-history')).status, 403);
  assert.deepEqual((await request('data', admin)).state, state);
});
test('staff cannot change stored marks, close an incident or edit a saved control note', async () => {
  for (const change of [
    s => s.controls[0].marks.pop(),
    s => { s.weeklyCleaning[0].marks[0].time = '18:00'; },
    s => s.cleaning[0].marks.push({ date, time: '01:00' }),
    s => { s.deviations[0].status = 'closed'; },
    s => { s.controlLog[0].note = 'Ny'; },
    s => { s.cleaning[0].title = 'Ny oppgave'; },
    s => s.weeklyCleaning.push({ id: 'extra', marks: [{ date, time, week }] }),
    s => s.cleaningLog.push({ id: 'extra', date, time, cleaningId: 'extra', title: 'Ny' }),
    s => s.cleaningLog.push({ ...s.cleaningLog[0], id: 'new', title: 'Ny' })
  ]) {
    const draft = structuredClone(state);
    change(draft);
    assert.equal((await save(staff, draft, 1)).status, 403);
  }
});
test('admin can correct an entry, concurrent copies cannot overwrite it and staff can append afterwards', async () => {
  const draft = structuredClone(state);
  draft.temps[0].value = '2';
  draft.cleaningLog[0].time = draft.cleaning[0].marks[0].time = '11:30';
  assert.equal((await save(admin, draft, 1, 'edit-history')).status, 200);
  assert.equal((await save(admin, state, 1, 'edit-history')).status, 409);
  assert.equal((await save(staff, state, 1)).status, 409);
  assert.deepEqual((await request('data', staff)).state, draft);
  draft.temps.push({ id: 'second', date, time: '23:00', value: '5' });
  const today = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Europe/Oslo' }).format(new Date());
  draft.controls[0].marks.push({ date: today, time });
  draft.controlLog.push({ id: 'cl2', controlId: 'c', date: today, time });
  draft.cleaning[0].marks.push({ date: today, time });
  draft.cleaningLog.push({ id: 'first', cleaningId: 'd', date: today, time });
  assert.equal((await save(staff, draft, 2)).status, 200);
  draft.cleaning.push({ id: 'd2', marks: [{ date: today, time }] });
  draft.cleaningLog.push({ id: 'second', cleaningId: 'd2', date: today, time });
  assert.equal((await save(staff, draft, 3)).status, 200);
  assert.deepEqual((await request('data', admin)).state, draft);
});
