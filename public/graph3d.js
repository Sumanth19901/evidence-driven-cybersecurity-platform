export function resolveIncidentSelection(hit) {
  const node = hit?.object?.userData ?? hit?.userData;
  if (node?.kind === 'incident') return node.incidentId ?? null;
  if (node?.kind === 'entity' && Array.isArray(node.incidentIds)) return node.incidentIds[0] ?? null;
  return null;
}

export function formatGraphNodeLabel(node) {
  if (node?.kind === 'incident') {
    const severity = node.severity === 'unknown' ? 'Unrated' : `${node.severity[0].toUpperCase()}${node.severity.slice(1)}`;
    return `${severity} incident · Risk ${node.riskScore}/100 · ${node.label}`;
  }
  const type = node?.entityType === 'sourceIp' ? 'Source IP' : node?.entityType === 'actor' ? 'User / actor' : 'Host';
  return `${type}: ${node?.label ?? 'Unknown entity'}`;
}

export function layoutGraphNodes(nodes) {
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));
  const total = Math.max(nodes.length, 1);
  return nodes.map((node, index) => {
    const y = 1 - (2 * (index + 0.5)) / total;
    const radius = Math.sqrt(Math.max(0, 1 - y * y));
    const angle = index * goldenAngle;
    const shell = node.kind === 'incident' ? 3.2 : 5.4;
    return {
      id: node.id,
      x: Math.cos(angle) * radius * shell,
      y: y * shell,
      z: Math.sin(angle) * radius * shell
    };
  });
}

export function mountIncidentGraph(THREE, container, model, { onSelect, onUnavailable } = {}) {
  const width = Math.max(container.clientWidth, 320);
  const height = Math.max(container.clientHeight, 280);
  const renderer = new THREE.WebGLRenderer({ alpha: false, antialias: true, powerPreference: 'low-power' });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
  renderer.setSize(width, height, false);
  renderer.domElement.className = 'incident-graph-canvas';
  renderer.domElement.setAttribute('aria-hidden', 'true');
  container.replaceChildren(renderer.domElement);
  const tooltip = document.createElement('div');
  tooltip.className = 'graph-tooltip';
  tooltip.hidden = true;
  tooltip.setAttribute('aria-hidden', 'true');
  container.appendChild(tooltip);

  const scene = new THREE.Scene();
  scene.background = new THREE.Color('#071522');
  const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 80);
  camera.position.z = 14;
  scene.add(new THREE.HemisphereLight('#d8f4ff', '#10243a', 2.2));
  const keyLight = new THREE.PointLight('#62e6dc', 65, 40);
  keyLight.position.set(-4, 6, 10);
  scene.add(keyLight);

  const graph = new THREE.Group();
  scene.add(graph);
  const positions = layoutGraphNodes(model.nodes);
  const positionsById = new Map(positions.map((point) => [point.id, point]));
  const nodeMeshes = [];
  const labelsById = new Map(model.nodes.map((node) => [node.id, formatGraphNodeLabel(node)]));
  const materials = new Map();
  const sphereGeometry = new THREE.SphereGeometry(1, 20, 14);
  const getMaterial = (color) => {
    if (!materials.has(color)) {
      materials.set(color, new THREE.MeshStandardMaterial({ color, roughness: 0.38, metalness: 0.08 }));
    }
    return materials.get(color);
  };
  const lineMaterial = new THREE.LineBasicMaterial({ color: '#81a6c5', transparent: true, opacity: 0.32 });

  for (const edge of model.edges) {
    const from = positionsById.get(edge.sourceId);
    const to = positionsById.get(edge.targetId);
    if (!from || !to) continue;
    const geometry = new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(from.x, from.y, from.z),
      new THREE.Vector3(to.x, to.y, to.z)
    ]);
    graph.add(new THREE.Line(geometry, lineMaterial));
  }

  for (const node of model.nodes) {
    const point = positionsById.get(node.id);
    if (!point) continue;
    const mesh = new THREE.Mesh(sphereGeometry, getMaterial(node.color));
    mesh.position.set(point.x, point.y, point.z);
    const size = node.kind === 'incident' ? 0.25 + Math.min(Math.max(node.riskScore, 0), 100) / 500 : 0.19;
    mesh.scale.setScalar(size);
    mesh.userData = { id: node.id, kind: node.kind, incidentId: node.incidentId, incidentIds: node.incidentIds };
    graph.add(mesh);
    nodeMeshes.push(mesh);
  }

  const canvas = renderer.domElement;
  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2();
  let dragStart = null;
  let frameId = 0;
  let disposed = false;
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const updateHover = (event) => {
    const bounds = canvas.getBoundingClientRect();
    pointer.set(((event.clientX - bounds.left) / Math.max(bounds.width, 1)) * 2 - 1, -((event.clientY - bounds.top) / Math.max(bounds.height, 1)) * 2 + 1);
    raycaster.setFromCamera(pointer, camera);
    const [hit] = raycaster.intersectObjects(nodeMeshes, false);
    if (!hit) {
      tooltip.hidden = true;
      canvas.style.cursor = dragStart ? 'grabbing' : 'grab';
      return;
    }
    tooltip.textContent = labelsById.get(hit.object.userData.id) ?? 'Graph node';
    tooltip.style.left = `${Math.max(8, Math.min(bounds.width - 220, event.clientX - bounds.left + 14))}px`;
    tooltip.style.top = `${Math.max(8, Math.min(bounds.height - 48, event.clientY - bounds.top + 14))}px`;
    tooltip.hidden = false;
    canvas.style.cursor = dragStart ? 'grabbing' : 'pointer';
  };

  const onPointerDown = (event) => {
    dragStart = { x: event.clientX, y: event.clientY, rotationY: graph.rotation.y, rotationX: graph.rotation.x };
    canvas.setPointerCapture?.(event.pointerId);
  };
  const onPointerMove = (event) => {
    if (dragStart) {
      graph.rotation.y = dragStart.rotationY + (event.clientX - dragStart.x) * 0.006;
      graph.rotation.x = Math.max(-0.8, Math.min(0.8, dragStart.rotationX + (event.clientY - dragStart.y) * 0.004));
      return;
    }
    updateHover(event);
  };
  const onPointerUp = (event) => {
    if (!dragStart) return;
    const moved = Math.hypot(event.clientX - dragStart.x, event.clientY - dragStart.y);
    dragStart = null;
    if (moved > 6) return;
    const bounds = canvas.getBoundingClientRect();
    pointer.set(((event.clientX - bounds.left) / Math.max(bounds.width, 1)) * 2 - 1, -((event.clientY - bounds.top) / Math.max(bounds.height, 1)) * 2 + 1);
    raycaster.setFromCamera(pointer, camera);
    const [hit] = raycaster.intersectObjects(nodeMeshes, false);
    const incidentId = resolveIncidentSelection(hit);
    if (incidentId) onSelect?.(incidentId);
  };
  const onPointerCancel = () => { dragStart = null; };
  const onContextLost = (event) => {
    event.preventDefault();
    onUnavailable?.(new Error('WebGL context was lost'));
  };

  canvas.addEventListener('pointerdown', onPointerDown);
  canvas.addEventListener('pointermove', onPointerMove);
  canvas.addEventListener('pointerup', onPointerUp);
  canvas.addEventListener('pointercancel', onPointerCancel);
  canvas.addEventListener('webglcontextlost', onContextLost);

  const resize = () => {
    if (disposed) return;
    const nextWidth = Math.max(container.clientWidth, 320);
    const nextHeight = Math.max(container.clientHeight, 280);
    camera.aspect = nextWidth / nextHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(nextWidth, nextHeight, false);
  };
  const observer = typeof ResizeObserver === 'function' ? new ResizeObserver(resize) : null;
  observer?.observe(container);
  if (!observer) window.addEventListener('resize', resize);

  const animate = () => {
    if (disposed) return;
    frameId = requestAnimationFrame(animate);
    if (!reducedMotion && !document.body.classList.contains('motion-paused') && !dragStart) graph.rotation.y += 0.0007;
    renderer.render(scene, camera);
  };
  frameId = requestAnimationFrame(animate);

  return {
    dispose() {
      if (disposed) return;
      disposed = true;
      cancelAnimationFrame(frameId);
      observer?.disconnect();
      if (!observer) window.removeEventListener('resize', resize);
      canvas.removeEventListener('pointerdown', onPointerDown);
      canvas.removeEventListener('pointermove', onPointerMove);
      canvas.removeEventListener('pointerup', onPointerUp);
      canvas.removeEventListener('pointercancel', onPointerCancel);
      canvas.removeEventListener('webglcontextlost', onContextLost);
      sphereGeometry.dispose();
      for (const material of materials.values()) material.dispose();
      lineMaterial.dispose();
      for (const child of graph.children) if (child.geometry && child.geometry !== sphereGeometry) child.geometry.dispose();
      renderer.dispose();
      container.replaceChildren();
    }
  };
}

