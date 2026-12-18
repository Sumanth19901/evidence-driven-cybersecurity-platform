import assert from 'node:assert/strict';
import test from 'node:test';
import { formatGraphNodeLabel, resolveIncidentSelection } from '../public/graph3d.js';
import * as THREE from '../public/vendor/three.module.js';

test('the locally vendored Three.js build is the pinned r187 release', () => {
  assert.equal(THREE.REVISION, '187');
});

test('clicking an incident node selects its incident', () => {
  assert.equal(resolveIncidentSelection({ object: { userData: { kind: 'incident', incidentId: 'inc-42' } } }), 'inc-42');
});

test('clicking a shared entity opens its highest-risk linked incident', () => {
  assert.equal(resolveIncidentSelection({ object: { userData: { kind: 'entity', incidentIds: ['inc-high', 'inc-low'] } } }), 'inc-high');
});

test('non-incident graph objects do not trigger incident selection', () => {
  assert.equal(resolveIncidentSelection({ object: { userData: { kind: 'decoration' } } }), null);
  assert.equal(resolveIncidentSelection(null), null);
});

test('3D node descriptions identify incident risk and entity type', () => {
  assert.equal(formatGraphNodeLabel({ kind: 'incident', severity: 'high', riskScore: 82, label: 'Encoded command' }), 'High incident · Risk 82/100 · Encoded command');
  assert.equal(formatGraphNodeLabel({ kind: 'entity', entityType: 'actor', label: 'svc-app' }), 'User / actor: svc-app');
});

