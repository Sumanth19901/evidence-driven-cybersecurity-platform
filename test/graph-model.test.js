import assert from 'node:assert/strict';
import test from 'node:test';
import { buildGraphModel, SEVERITY_COLORS } from '../public/graph-model.js';

test('graph model links incidents with source IPs, actors, and hosts and deduplicates shared entities', () => {
  const incidents = [
    {
      id: 'inc-a', title: 'Suspicious login', severity: 'high', riskScore: 74,
      correlationKeys: { sourceIps: ['198.51.100.4'], actors: ['svc-build'], hosts: ['build-01'] }
    },
    {
      id: 'inc-b', title: 'Privilege escalation', severity: 'critical', riskScore: 96,
      correlationKeys: { sourceIps: ['198.51.100.4'], actors: ['admin'], hosts: ['db-01'] }
    }
  ];

  const model = buildGraphModel(incidents);
  const nodesById = new Map(model.nodes.map((node) => [node.id, node]));

  assert.equal(model.nodes.filter((node) => node.kind === 'incident').length, 2);
  assert.equal(model.nodes.filter((node) => node.kind === 'entity').length, 5);
  assert.equal(nodesById.get('incident:inc-a').color, SEVERITY_COLORS.high);
  assert.equal(nodesById.get('incident:inc-b').color, SEVERITY_COLORS.critical);
  assert.deepEqual(nodesById.get('entity:sourceIp:198.51.100.4').incidentIds, ['inc-b', 'inc-a']);
  assert.ok(nodesById.has('entity:actor:svc-build'));
  assert.ok(nodesById.has('entity:host:db-01'));
  assert.equal(model.edges.filter((edge) => edge.targetId === 'entity:sourceIp:198.51.100.4').length, 2);
});

test('graph model can recover entity links from the incident timeline', () => {
  const model = buildGraphModel([{
    id: 'inc-timeline',
    severity: 'medium',
    timeline: [{ actor: 'analyst-user', sourceIp: '203.0.113.8', host: 'workstation-3' }]
  }]);

  assert.ok(model.nodes.some((node) => node.id === 'entity:actor:analyst-user'));
  assert.ok(model.nodes.some((node) => node.id === 'entity:sourceIp:203.0.113.8'));
  assert.ok(model.nodes.some((node) => node.id === 'entity:host:workstation-3'));
});

test('graph model caps the 3D scene at the 40 highest-risk incidents', () => {
  const incidents = Array.from({ length: 42 }, (_, index) => ({
    id: `inc-${index + 1}`, severity: 'low', riskScore: index
  }));
  const model = buildGraphModel(incidents);

  assert.equal(model.nodes.filter((node) => node.kind === 'incident').length, 40);
  assert.equal(model.nodes.find((node) => node.kind === 'incident').incidentId, 'inc-42');
  assert.equal(model.omittedIncidents, 2);
});

