const { test } = require('node:test');
const assert = require('node:assert/strict');
const { summarize } = require('./dist/server.cjs');
test('duplicates removed and values sorted', () => assert.deepEqual(summarize([3, 1, 3, 2]), [1, 2, 3]));
test('empty input remains empty', () => assert.deepEqual(summarize([]), []));
test('input is not mutated', () => { const values = [2, 1, 2]; summarize(values); assert.deepEqual(values, [2, 1, 2]); });
