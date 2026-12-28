import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { Gift, Snowflake } from 'lucide-react';
import {
  isChristmasDay,
  isDecemberSeason,
  SeasonalWinterAtmosphere,
} from '../scene/seasonalAtmosphere';
import { HolidayGiftModal } from './HolidayGiftModal';
import type {
  ActiveLock,
  AuditRecord,
  ProductFace,
  RingBufferSlot,
  SpatialNodeState,
} from '../types/triad';

export type CameraPreset = 'overview' | 'hub' | 'top' | 'low';

export interface SceneInspectionTarget {
  kind: 'node' | 'shard' | 'persona' | 'conduit';
  id: string;
  label: string;
  summary: string;
}

interface TriadViewport3DProps {
  activeFace: ProductFace;
  nodes: SpatialNodeState[];
  ringBuffer: RingBufferSlot[];
  activeLocks: Record<string, ActiveLock>;
  shardCount: number;
  latestAudit: AuditRecord | null;
  cameraPreset: CameraPreset;
  cameraTriggerNonce: number;
  isRunning: boolean;
  octreeQueryActive: boolean;
  onSelectTarget: (target: SceneInspectionTarget) => void;
}

// Reusable module-scope math helpers (zero GC inside render loop)
const _vec3A = new THREE.Vector3();
const _vec3B = new THREE.Vector3();
const _color = new THREE.Color();

const CAMERA_PRESETS: Record<CameraPreset, { pos: [number, number, number]; target: [number, number, number] }> = {
  overview: { pos: [7.4, 5.4, 8.8], target: [0, 0.8, 0] },
  hub: { pos: [3.2, 2.3, 4.1], target: [0, 0.9, 0] },
  top: { pos: [0.2, 11.2, 2.8], target: [0, 0.4, 0] },
  low: { pos: [6.8, 1.5, 6.2], target: [0, 1.2, 0] },
};

function createCalibrationFloorTexture(): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 1024;
  canvas.height = 1024;
  const ctx = canvas.getContext('2d')!;

  ctx.fillStyle = '#090d14';
  ctx.fillRect(0, 0, 1024, 1024);

  // Subtle calibration grid
  ctx.strokeStyle = 'rgba(56, 189, 248, 0.08)';
  ctx.lineWidth = 1;
  const step = 64;
  for (let i = 0; i <= 1024; i += step) {
    ctx.beginPath();
    ctx.moveTo(i, 0);
    ctx.lineTo(i, 1024);
    ctx.stroke();

    ctx.beginPath();
    ctx.moveTo(0, i);
    ctx.lineTo(1024, i);
    ctx.stroke();
  }

  // Concentric telemetry rings
  const cx = 512;
  const cy = 512;
  [160, 290, 420].forEach((r, idx) => {
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.strokeStyle = idx === 1 ? 'rgba(16, 185, 129, 0.16)' : 'rgba(56, 189, 248, 0.12)';
    ctx.lineWidth = 2;
    ctx.stroke();
  });

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  return tex;
}

function createContactShadowTexture(): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 256;
  const ctx = canvas.getContext('2d')!;
  const grad = ctx.createRadialGradient(128, 128, 8, 128, 128, 124);
  grad.addColorStop(0, 'rgba(0, 0, 0, 0.72)');
  grad.addColorStop(0.55, 'rgba(0, 0, 0, 0.28)');
  grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 256, 256);
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

// Composite 5-part Autonomous Drone / Spatial Node assembly
function buildCompositeSpatialNode(index: number): {
  group: THREE.Group;
  coreMat: THREE.MeshStandardMaterial;
  haloMat: THREE.MeshBasicMaterial;
  emitterMat: THREE.MeshStandardMaterial;
  rotors: THREE.Mesh[];
  collider: THREE.Mesh;
} {
  const group = new THREE.Group();
  group.name = `spatial-node-${index}`;

  const bodyMat = new THREE.MeshStandardMaterial({
    color: 0x1e293b,
    metalness: 0.85,
    roughness: 0.25,
  });
  const trimMat = new THREE.MeshStandardMaterial({
    color: 0x64748b,
    metalness: 0.9,
    roughness: 0.18,
  });
  const emitterMat = new THREE.MeshStandardMaterial({
    color: 0x0ea5e9,
    emissive: 0x0284c7,
    emissiveIntensity: 0.9,
    metalness: 0.3,
    roughness: 0.35,
  });

  // Part 1: Chamfered hexagonal chassis hull
  const hull = new THREE.Mesh(new THREE.CylinderGeometry(0.16, 0.2, 0.09, 6), bodyMat);
  hull.castShadow = true;
  group.add(hull);

  // Part 2: Upper optical dome
  const dome = new THREE.Mesh(
    new THREE.SphereGeometry(0.09, 16, 12, 0, Math.PI * 2, 0, Math.PI * 0.55),
    trimMat
  );
  dome.position.y = 0.04;
  group.add(dome);

  // Part 3: Telemetry emitter collar
  const collar = new THREE.Mesh(new THREE.TorusGeometry(0.17, 0.016, 8, 24), emitterMat);
  collar.rotation.x = Math.PI / 2;
  group.add(collar);

  // Parts 4-7: 4 Rotor arms & shrouds
  const rotors: THREE.Mesh[] = [];
  const shroudGeo = new THREE.TorusGeometry(0.065, 0.012, 6, 16);
  const armGeo = new THREE.BoxGeometry(0.18, 0.018, 0.025);
  for (let a = 0; a < 4; a++) {
    const ang = (a * Math.PI) / 2 + Math.PI / 4;
    const arm = new THREE.Mesh(armGeo, trimMat);
    arm.position.set(Math.cos(ang) * 0.14, 0.01, Math.sin(ang) * 0.14);
    arm.rotation.y = -ang;
    group.add(arm);

    const shroud = new THREE.Mesh(shroudGeo, bodyMat);
    shroud.rotation.x = Math.PI / 2;
    shroud.position.set(Math.cos(ang) * 0.22, 0.025, Math.sin(ang) * 0.22);
    group.add(shroud);
    rotors.push(shroud);
  }

  // Part 8: 0.8mm Deadband Envelope sphere
  const haloMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.14,
    wireframe: true,
  });
  const deadbandEnvelope = new THREE.Mesh(new THREE.IcosahedronGeometry(0.32, 1), haloMat);
  group.add(deadbandEnvelope);

  // Invisible raycast collider on Layer 1
  const collider = new THREE.Mesh(
    new THREE.SphereGeometry(0.36, 10, 10),
    new THREE.MeshBasicMaterial({ visible: false })
  );
  collider.layers.set(1);
  group.add(collider);

  return { group, coreMat: bodyMat, haloMat, emitterMat, rotors, collider };
}

// Composite 5-part Lock Shard Vault assembly (Face 2)
function buildCompositeShardVault(shardIndex: number): {
  group: THREE.Group;
  ringMat: THREE.MeshStandardMaterial;
  leaseBar: THREE.Mesh;
  leaseMat: THREE.MeshStandardMaterial;
  collar: THREE.Mesh;
  collider: THREE.Mesh;
} {
  const group = new THREE.Group();
  const housingMat = new THREE.MeshStandardMaterial({
    color: 0x162032,
    metalness: 0.88,
    roughness: 0.22,
  });
  const accentMat = new THREE.MeshStandardMaterial({
    color: 0x475569,
    metalness: 0.92,
    roughness: 0.15,
  });
  const ringMat = new THREE.MeshStandardMaterial({
    color: 0x10b981,
    emissive: 0x059669,
    emissiveIntensity: 0.8,
    metalness: 0.4,
    roughness: 0.3,
  });
  const leaseMat = new THREE.MeshStandardMaterial({
    color: 0x06b6d4,
    emissive: 0x0891b2,
    emissiveIntensity: 0.7,
    metalness: 0.5,
    roughness: 0.25,
  });

  // Base flange (grounded at y=0)
  const base = new THREE.Mesh(new THREE.CylinderGeometry(0.54, 0.62, 0.16, 8), housingMat);
  base.position.y = 0.08;
  base.castShadow = true;
  base.receiveShadow = true;
  group.add(base);

  // Stator barrel
  const barrel = new THREE.Mesh(new THREE.CylinderGeometry(0.42, 0.46, 0.58, 12), accentMat);
  barrel.position.y = 0.45;
  barrel.castShadow = true;
  group.add(barrel);

  // Rotating locking collar
  const collar = new THREE.Mesh(new THREE.TorusGeometry(0.47, 0.045, 10, 24), ringMat);
  collar.rotation.x = Math.PI / 2;
  collar.position.y = 0.72;
  group.add(collar);

  // Vertical TTL lease column
  const leaseGeo = new THREE.CylinderGeometry(0.18, 0.18, 1.0, 16);
  leaseGeo.translate(0, 0.5, 0);
  const leaseBar = new THREE.Mesh(leaseGeo, leaseMat);
  leaseBar.position.y = 0.74;
  leaseBar.scale.y = 0.2;
  group.add(leaseBar);

  // Crown cap
  const crown = new THREE.Mesh(new THREE.CylinderGeometry(0.28, 0.36, 0.1, 8), housingMat);
  crown.position.y = 0.78;
  group.add(crown);

  // Raycast proxy
  const collider = new THREE.Mesh(
    new THREE.CylinderGeometry(0.65, 0.65, 2.0, 8),
    new THREE.MeshBasicMaterial({ visible: false })
  );
  collider.position.y = 1.0;
  collider.layers.set(1);
  collider.userData = { shardIndex };
  group.add(collider);

  return { group, ringMat, leaseBar, leaseMat, collar, collider };
}

// Composite Digital Twin Head-Tracking Coherence Pair (Face 3: Spatial Compute)
function buildCompositeSpatialTwinRig(index: number): {
  realGroup: THREE.Group;
  predGroup: THREE.Group;
  realMat: THREE.MeshBasicMaterial;
  visorMat: THREE.MeshStandardMaterial;
  collider: THREE.Mesh;
} {
  const realGroup = new THREE.Group();
  realGroup.name = `spatial-twin-real-${index}`;
  const realMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    wireframe: true,
    transparent: true,
    opacity: 0.48,
  });
  const realVisor = new THREE.Mesh(new THREE.BoxGeometry(0.32, 0.14, 0.18), realMat);
  realGroup.add(realVisor);
  const realReticle = new THREE.Mesh(new THREE.TorusGeometry(0.24, 0.012, 6, 20), realMat);
  realReticle.rotation.x = Math.PI / 2;
  realGroup.add(realReticle);

  const predGroup = new THREE.Group();
  predGroup.name = `spatial-twin-pred-${index}`;
  const chassisMat = new THREE.MeshStandardMaterial({
    color: 0x1e293b,
    metalness: 0.88,
    roughness: 0.22,
  });
  const visorMat = new THREE.MeshStandardMaterial({
    color: 0x06b6d4,
    emissive: 0x0891b2,
    emissiveIntensity: 0.85,
    metalness: 0.45,
    roughness: 0.2,
  });
  const strapMat = new THREE.MeshStandardMaterial({
    color: 0x475569,
    metalness: 0.85,
    roughness: 0.28,
  });

  // HMD main optical visor
  const pod = new THREE.Mesh(new THREE.BoxGeometry(0.34, 0.14, 0.17), chassisMat);
  pod.castShadow = true;
  predGroup.add(pod);

  // Curved glowing front optical slit
  const slit = new THREE.Mesh(new THREE.BoxGeometry(0.28, 0.055, 0.03), visorMat);
  slit.position.set(0, 0.01, 0.088);
  predGroup.add(slit);

  // Head-band halo & side tracking arms
  const headband = new THREE.Mesh(
    new THREE.TorusGeometry(0.16, 0.016, 8, 24, Math.PI * 1.3),
    strapMat
  );
  headband.rotation.x = Math.PI / 2;
  headband.rotation.z = -Math.PI * 0.15;
  headband.position.z = -0.05;
  predGroup.add(headband);

  // Layer 1 raycast proxy
  const collider = new THREE.Mesh(
    new THREE.SphereGeometry(0.34, 10, 10),
    new THREE.MeshBasicMaterial({ visible: false })
  );
  collider.layers.set(1);
  predGroup.add(collider);

  return { realGroup, predGroup, realMat, visorMat, collider };
}

export const TriadViewport3D: React.FC<TriadViewport3DProps> = ({
  activeFace,
  nodes,
  ringBuffer,
  activeLocks,
  shardCount,
  latestAudit,
  cameraPreset,
  cameraTriggerNonce,
  isRunning,
  octreeQueryActive,
  onSelectTarget,
}) => {
  const mountRef = useRef<HTMLDivElement | null>(null);

  // Mutable live props stored in refs so WebGL scene never tears down on React state updates
  const propsRef = useRef({
    activeFace,
    nodes,
    ringBuffer,
    activeLocks,
    shardCount,
    latestAudit,
    isRunning,
    octreeQueryActive,
  });
  propsRef.current = {
    activeFace,
    nodes,
    ringBuffer,
    activeLocks,
    shardCount,
    latestAudit,
    isRunning,
    octreeQueryActive,
  };

  const onSelectRef = useRef(onSelectTarget);
  onSelectRef.current = onSelectTarget;

  // Permanent recurring December 3D winter atmosphere & Christmas Day (Dec 25) Special
  const inDecember = isDecemberSeason();
  const [winterEnabled, setWinterEnabled] = useState<boolean>(() => isDecemberSeason());
  const [christmasHatPreview, setChristmasHatPreview] = useState<boolean>(() => isChristmasDay());
  const [snowDepthCm, setSnowDepthCm] = useState<number>(0.8);
  const [hoverTip, setHoverTip] = useState<{
    x: number;
    y: number;
    target: SceneInspectionTarget;
  } | null>(null);
  const [showGiftModal, setShowGiftModal] = useState<boolean>(() => {
    if (!isChristmasDay()) return false;
    try {
      return localStorage.getItem('veklom_triad_holiday_seen_2026') !== 'true';
    } catch {
      return true;
    }
  });
  const seasonalRef = useRef<SeasonalWinterAtmosphere | null>(null);
  const seasonalOptsRef = useRef({ winterEnabled, christmasHatPreview });
  seasonalOptsRef.current = { winterEnabled, christmasHatPreview };

  useEffect(() => {
    seasonalRef.current?.setOptions({
      winterEnabled,
      christmasHatEnabled: christmasHatPreview,
    });
  }, [winterEnabled, christmasHatPreview]);

  const cameraAnimRef = useRef<{
    active: boolean;
    pos: THREE.Vector3;
    target: THREE.Vector3;
  }>({
    active: false,
    pos: new THREE.Vector3(...CAMERA_PRESETS.overview.pos),
    target: new THREE.Vector3(...CAMERA_PRESETS.overview.target),
  });

  // Trigger smooth camera preset transitions
  useEffect(() => {
    const preset = CAMERA_PRESETS[cameraPreset];
    cameraAnimRef.current.pos.set(...preset.pos);
    cameraAnimRef.current.target.set(...preset.target);
    cameraAnimRef.current.active = true;
  }, [cameraPreset, cameraTriggerNonce]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    // 1. Software WebGL probe
    const isSoftwareGl = (() => {
      try {
        const gl = document.createElement('canvas').getContext('webgl2');
        if (!gl) return true;
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
        const gpu = String(gl.getParameter(param));
        gl.getExtension('WEBGL_lose_context')?.loseContext();
        return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
      } catch {
        return true;
      }
    })();

    // 2. Renderer setup
    const renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      powerPreference: 'high-performance',
    });
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.12;
    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    renderer.shadowMap.enabled = !isSoftwareGl;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    renderer.setSize(container.clientWidth, container.clientHeight);
    container.appendChild(renderer.domElement);

    // 3. Scene & Studio Environment Reflection
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x070a0f);
    scene.fog = new THREE.FogExp2(0x070a0f, 0.026);

    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    scene.environment = pmremGenerator.fromScene(new RoomEnvironment(), 0.04).texture;
    pmremGenerator.dispose();

    // 4. Camera & Controls
    const camera = new THREE.PerspectiveCamera(
      46,
      container.clientWidth / Math.max(1, container.clientHeight),
      0.1,
      120
    );
    camera.position.set(...CAMERA_PRESETS.overview.pos);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.06;
    controls.minDistance = 2.6;
    controls.maxDistance = 24;
    controls.maxPolarAngle = Math.PI * 0.485;
    controls.target.set(...CAMERA_PRESETS.overview.target);

    // Cancel camera preset lerp immediately on user interaction
    const handleControlStart = () => {
      cameraAnimRef.current.active = false;
    };
    controls.addEventListener('start', handleControlStart);

    // 5. Three-Point Warm/Cool Studio Lighting
    const hemiLight = new THREE.HemisphereLight(0x8bb8e8, 0x0b101b, 0.9);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xfff1dc, 2.0);
    keyLight.position.set(7, 11, 6);
    keyLight.castShadow = !isSoftwareGl;
    keyLight.shadow.mapSize.set(1024, 1024);
    keyLight.shadow.camera.near = 1;
    keyLight.shadow.camera.far = 30;
    keyLight.shadow.camera.left = -9;
    keyLight.shadow.camera.right = 9;
    keyLight.shadow.camera.top = 9;
    keyLight.shadow.camera.bottom = -9;
    keyLight.shadow.bias = -0.0005;
    keyLight.shadow.normalBias = 0.02;
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 1.15);
    rimLight.position.set(-7, 5, -7);
    scene.add(rimLight);

    // 6. Grounded Calibration Deck & Contact Shadow
    const floorTex = createCalibrationFloorTexture();
    floorTex.anisotropy = renderer.capabilities.getMaxAnisotropy();
    const floorMat = new THREE.MeshStandardMaterial({
      map: floorTex,
      roughness: 0.72,
      metalness: 0.35,
      polygonOffset: true,
      polygonOffsetFactor: 1,
      polygonOffsetUnits: 1,
    });
    const floorMesh = new THREE.Mesh(new THREE.CircleGeometry(18, 64), floorMat);
    floorMesh.rotation.x = -Math.PI / 2;
    floorMesh.receiveShadow = true;
    scene.add(floorMesh);

    const contactShadowTex = createContactShadowTexture();
    const contactShadow = new THREE.Mesh(
      new THREE.PlaneGeometry(4.4, 4.4),
      new THREE.MeshBasicMaterial({
        map: contactShadowTex,
        transparent: true,
        depthWrite: false,
        opacity: 0.55,
      })
    );
    contactShadow.rotation.x = -Math.PI / 2;
    contactShadow.position.y = 0.015;
    scene.add(contactShadow);

    // 7. CENTRAL TRIAD CORE HUB (Always visible — unified single core engine)
    const hubGroup = new THREE.Group();
    scene.add(hubGroup);

    const plinthMat = new THREE.MeshStandardMaterial({
      color: 0x111827,
      metalness: 0.85,
      roughness: 0.32,
    });
    const steelMat = new THREE.MeshStandardMaterial({
      color: 0x64748b,
      metalness: 0.92,
      roughness: 0.16,
    });
    const coreGlassMat = new THREE.MeshPhysicalMaterial({
      color: 0x38bdf8,
      metalness: 0.1,
      roughness: 0.08,
      transmission: isSoftwareGl ? 0 : 0.82,
      transparent: true,
      opacity: isSoftwareGl ? 0.35 : 1,
      ior: 1.55,
      thickness: 0.8,
      clearcoat: 1.0,
    });
    const innerKernelMat = new THREE.MeshStandardMaterial({
      color: 0x06b6d4,
      emissive: 0x0284c7,
      emissiveIntensity: 1.2,
      metalness: 0.6,
      roughness: 0.2,
    });

    // Plinth (grounded at y=0)
    const plinth = new THREE.Mesh(new THREE.CylinderGeometry(1.15, 1.35, 0.24, 8), plinthMat);
    plinth.position.y = 0.12;
    plinth.castShadow = true;
    plinth.receiveShadow = true;
    hubGroup.add(plinth);

    const statorLower = new THREE.Mesh(new THREE.TorusGeometry(0.95, 0.045, 12, 36), steelMat);
    statorLower.rotation.x = Math.PI / 2;
    statorLower.position.y = 0.28;
    hubGroup.add(statorLower);

    const coreKernel = new THREE.Mesh(new THREE.OctahedronGeometry(0.42, 1), innerKernelMat);
    coreKernel.position.y = 0.95;
    hubGroup.add(coreKernel);

    const coreDome = new THREE.Mesh(new THREE.IcosahedronGeometry(0.66, 2), coreGlassMat);
    coreDome.position.y = 0.95;
    coreDome.renderOrder = 2;
    hubGroup.add(coreDome);

    const gimbalRing1 = new THREE.Mesh(new THREE.TorusGeometry(0.84, 0.02, 8, 48), steelMat);
    gimbalRing1.position.y = 0.95;
    hubGroup.add(gimbalRing1);

    // 24-Slot Priority-Weighted Ring Buffer segments around hub
    const ringSlots: Array<{ mesh: THREE.Mesh; mat: THREE.MeshStandardMaterial }> = [];
    const slotGeo = new THREE.BoxGeometry(0.14, 0.12, 0.26);
    for (let s = 0; s < 24; s++) {
      const mat = new THREE.MeshStandardMaterial({
        color: 0x1e293b,
        emissive: 0x0f172a,
        emissiveIntensity: 0.3,
        metalness: 0.7,
        roughness: 0.3,
      });
      const mesh = new THREE.Mesh(slotGeo, mat);
      const ang = (s / 24) * Math.PI * 2;
      mesh.position.set(Math.cos(ang) * 1.55, 0.14, Math.sin(ang) * 1.55);
      mesh.rotation.y = -ang;
      hubGroup.add(mesh);
      ringSlots.push({ mesh, mat });
    }

    // Permanent Recurring December 3D Winter Atmosphere & Christmas Day Hat on Central Triad Hub
    const seasonalAtmosphere = new SeasonalWinterAtmosphere(scene, hubGroup, {
      winterEnabled: seasonalOptsRef.current.winterEnabled,
      christmasHatEnabled: seasonalOptsRef.current.christmasHatPreview,
      hatY: 1.56,
    });
    seasonalRef.current = seasonalAtmosphere;
    let lastSnowHudSync = 0;

    // --- FACE 1: SWARM ROBOTICS LAYER ---
    const swarmGroup = new THREE.Group();
    scene.add(swarmGroup);
    const MAX_RENDERED_NODES = 16;
    const nodeRigs = Array.from({ length: MAX_RENDERED_NODES }, (_, idx) => {
      const rig = buildCompositeSpatialNode(idx);
      swarmGroup.add(rig.group);
      return rig;
    });

    // Dynamic transmission beams from nodes to hub
    const beamPositions = new Float32Array(MAX_RENDERED_NODES * 2 * 3);
    const beamGeo = new THREE.BufferGeometry();
    beamGeo.setAttribute('position', new THREE.BufferAttribute(beamPositions, 3));
    const beamLines = new THREE.LineSegments(
      beamGeo,
      new THREE.LineBasicMaterial({ color: 0x22d3ee, transparent: true, opacity: 0.55 })
    );
    swarmGroup.add(beamLines);

    // --- FACE 2: FINTECH CONCURRENCY SHARD VAULTS ---
    const fintechGroup = new THREE.Group();
    scene.add(fintechGroup);
    const MAX_SHARDS = 16;
    const shardVaults = Array.from({ length: MAX_SHARDS }, (_, idx) => {
      const vault = buildCompositeShardVault(idx);
      fintechGroup.add(vault.group);
      return vault;
    });

    // Legacy EVALSHA monolithic bottleneck rail
    const legacyLaneMat = new THREE.MeshStandardMaterial({
      color: 0xf43f5e,
      emissive: 0xbe123c,
      emissiveIntensity: 0.65,
      metalness: 0.6,
      roughness: 0.35,
    });
    const legacyMonolith = new THREE.Mesh(new THREE.BoxGeometry(0.85, 0.9, 0.85), legacyLaneMat);
    legacyMonolith.position.set(-4.8, 0.45, 0);
    fintechGroup.add(legacyMonolith);

    // --- FACE 3: SPATIAL COMPUTE & SPARSE-DIRTY MERKLE DAG ---
    const spatialGroup = new THREE.Group();
    scene.add(spatialGroup);

    // Octree 2x2x2 spatial lattice wireframe cells
    const octreeBoxes: Array<{ mesh: THREE.LineSegments; mat: THREE.LineBasicMaterial; key: string }> = [];
    const cellBoxGeo = new THREE.EdgesGeometry(new THREE.BoxGeometry(3.2, 1.8, 3.2));
    for (let ox = 0; ox < 2; ox++) {
      for (let oy = 0; oy < 2; oy++) {
        for (let oz = 0; oz < 2; oz++) {
          const mat = new THREE.LineBasicMaterial({
            color: 0x1e293b,
            transparent: true,
            opacity: 0.35,
          });
          const box = new THREE.LineSegments(cellBoxGeo, mat);
          box.position.set(ox === 0 ? -1.7 : 1.7, oy === 0 ? 0.95 : 2.85, oz === 0 ? -1.7 : 1.7);
          spatialGroup.add(box);
          octreeBoxes.push({ mesh: box, mat, key: `OCT-${ox}${oy}${oz}` });
        }
      }
    }

    // Merkle DAG branch crown above hub
    const merkleLeaves: Array<{ mesh: THREE.Mesh; mat: THREE.MeshStandardMaterial }> = [];
    const merkleRootMat = new THREE.MeshStandardMaterial({
      color: 0x10b981,
      emissive: 0x059669,
      emissiveIntensity: 1.0,
      metalness: 0.8,
      roughness: 0.15,
    });
    const merkleRootMesh = new THREE.Mesh(new THREE.OctahedronGeometry(0.36, 0), merkleRootMat);
    merkleRootMesh.position.set(0, 3.4, 0);
    spatialGroup.add(merkleRootMesh);

    const dagLinePos = new Float32Array(12 * 2 * 3);
    const dagLineGeo = new THREE.BufferGeometry();
    dagLineGeo.setAttribute('position', new THREE.BufferAttribute(dagLinePos, 3));
    const dagLines = new THREE.LineSegments(
      dagLineGeo,
      new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.45 })
    );
    spatialGroup.add(dagLines);

    for (let m = 0; m < 12; m++) {
      const ang = (m / 12) * Math.PI * 2;
      const mat = new THREE.MeshStandardMaterial({
        color: 0x334155,
        emissive: 0x0f172a,
        emissiveIntensity: 0.3,
        metalness: 0.85,
        roughness: 0.25,
      });
      const leaf = new THREE.Mesh(new THREE.BoxGeometry(0.24, 0.24, 0.24), mat);
      const lx = Math.cos(ang) * 2.1;
      const lz = Math.sin(ang) * 2.1;
      leaf.position.set(lx, 2.25, lz);
      spatialGroup.add(leaf);
      merkleLeaves.push({ mesh: leaf, mat });

      dagLinePos[m * 6] = lx;
      dagLinePos[m * 6 + 1] = 2.25;
      dagLinePos[m * 6 + 2] = lz;
      dagLinePos[m * 6 + 3] = 0;
      dagLinePos[m * 6 + 4] = 3.4;
      dagLinePos[m * 6 + 5] = 0;
    }
    dagLineGeo.attributes.position.needsUpdate = true;

    // Spatial Delta Heatmap floor ring (12 wedge tiles)
    const heatmapWedges: Array<{ mesh: THREE.Mesh; mat: THREE.MeshBasicMaterial }> = [];
    const arcStep = (Math.PI * 2) / 12;
    for (let h = 0; h < 12; h++) {
      const mat = new THREE.MeshBasicMaterial({
        color: 0x059669,
        transparent: true,
        opacity: 0.16,
        side: THREE.DoubleSide,
        depthWrite: false,
      });
      const wedge = new THREE.Mesh(
        new THREE.RingGeometry(2.05, 4.35, 6, 1, h * arcStep + 0.03, arcStep - 0.06),
        mat
      );
      wedge.rotation.x = -Math.PI / 2;
      wedge.position.y = 0.025;
      spatialGroup.add(wedge);
      heatmapWedges.push({ mesh: wedge, mat });
    }

    // 8 Digital Twin Head-Tracking Coherence Pairs (Real Sensor vs Kelvin-Voigt Predictive Twin)
    const MAX_TWIN_PAIRS = 8;
    const twinRigs = Array.from({ length: MAX_TWIN_PAIRS }, (_, idx) => {
      const rig = buildCompositeSpatialTwinRig(idx);
      spatialGroup.add(rig.realGroup);
      spatialGroup.add(rig.predGroup);
      return rig;
    });

    const twinDeltaPos = new Float32Array(MAX_TWIN_PAIRS * 2 * 3);
    const twinDeltaCol = new Float32Array(MAX_TWIN_PAIRS * 2 * 3);
    const twinDeltaGeo = new THREE.BufferGeometry();
    twinDeltaGeo.setAttribute('position', new THREE.BufferAttribute(twinDeltaPos, 3));
    twinDeltaGeo.setAttribute('color', new THREE.BufferAttribute(twinDeltaCol, 3));
    const twinDeltaLines = new THREE.LineSegments(
      twinDeltaGeo,
      new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.9 })
    );
    spatialGroup.add(twinDeltaLines);

    // --- FACE 4: AI AGENT 3-PERSONA AUDIT ARENA ---
    const auditGroup = new THREE.Group();
    scene.add(auditGroup);
    const personaSpecs = [
      { id: 'Reflex', label: 'Reflex Persona', color: 0x06b6d4 },
      { id: 'Architect', label: 'Architect Persona', color: 0x8b5cf6 },
      { id: 'Anchor', label: 'Anchor Persona', color: 0x10b981 },
    ];
    const personaTowers = personaSpecs.map((spec, idx) => {
      const tg = new THREE.Group();
      const ang = (idx / 3) * Math.PI * 2 - Math.PI / 2;
      tg.position.set(Math.cos(ang) * 3.1, 0, Math.sin(ang) * 3.1);
      tg.lookAt(0, 0, 0);

      const pBase = new THREE.Mesh(new THREE.CylinderGeometry(0.65, 0.78, 0.25, 6), plinthMat);
      pBase.position.y = 0.125;
      tg.add(pBase);

      const spire = new THREE.Mesh(new THREE.CylinderGeometry(0.28, 0.48, 2.2, 6), steelMat);
      spire.position.y = 1.3;
      tg.add(spire);

      const beaconMat = new THREE.MeshStandardMaterial({
        color: spec.color,
        emissive: spec.color,
        emissiveIntensity: 0.9,
        metalness: 0.4,
        roughness: 0.2,
      });
      const beacon = new THREE.Mesh(new THREE.OctahedronGeometry(0.28, 0), beaconMat);
      beacon.position.y = 2.7;
      tg.add(beacon);

      const collider = new THREE.Mesh(
        new THREE.CylinderGeometry(0.75, 0.75, 3.0, 6),
        new THREE.MeshBasicMaterial({ visible: false })
      );
      collider.position.y = 1.5;
      collider.layers.set(1);
      collider.userData = { kind: 'persona', id: spec.id, label: spec.label };
      tg.add(collider);

      auditGroup.add(tg);
      return { tg, beacon, beaconMat, collider, spec, worldPos: tg.position.clone() };
    });

    // SHA-256 Ground-Truth Crystal & 3-Persona Consensus Beams
    const auditCrystalMat = new THREE.MeshStandardMaterial({
      color: 0x10b981,
      emissive: 0x059669,
      emissiveIntensity: 1.15,
      metalness: 0.7,
      roughness: 0.15,
    });
    const auditCrystal = new THREE.Mesh(new THREE.OctahedronGeometry(0.42, 0), auditCrystalMat);
    auditCrystal.position.set(0, 2.35, 0);
    auditGroup.add(auditCrystal);

    const auditOrbitRing = new THREE.Mesh(new THREE.TorusGeometry(0.7, 0.025, 8, 36), steelMat);
    auditOrbitRing.rotation.x = Math.PI / 2;
    auditOrbitRing.position.set(0, 2.35, 0);
    auditGroup.add(auditOrbitRing);

    // 6 segments: 3 tower->crystal + 3 inter-persona triangle links
    const auditBeamPos = new Float32Array(6 * 2 * 3);
    const auditBeamCol = new Float32Array(6 * 2 * 3);
    const auditBeamGeo = new THREE.BufferGeometry();
    auditBeamGeo.setAttribute('position', new THREE.BufferAttribute(auditBeamPos, 3));
    auditBeamGeo.setAttribute('color', new THREE.BufferAttribute(auditBeamCol, 3));
    const auditBeamLines = new THREE.LineSegments(
      auditBeamGeo,
      new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.85 })
    );
    auditGroup.add(auditBeamLines);

    // --- FACE 5: INGEST ROUTER & MCP BUS ---
    const ingestGroup = new THREE.Group();
    scene.add(ingestGroup);
    const conduitSpecs = [
      { id: 'rest', label: 'REST /api/logs', color: 0x06b6d4 },
      { id: 'ws', label: 'WebSocket Stream', color: 0x10b981 },
      { id: 'paste', label: 'JSON Batch Ingest', color: 0xa855f7 },
      { id: 'mcp', label: 'MCP JSON-RPC :8080', color: 0xf59e0b },
    ];
    const conduitPulses: Array<{ mesh: THREE.Mesh; ang: number; speed: number }> = [];
    const conduitRigs = conduitSpecs.map((spec, idx) => {
      const cg = new THREE.Group();
      const ang = (idx / 4) * Math.PI * 2 + Math.PI / 4;
      const dist = 3.5;
      cg.position.set(Math.cos(ang) * dist, 0, Math.sin(ang) * dist);
      cg.lookAt(0, 0, 0);

      const manifold = new THREE.Mesh(new THREE.BoxGeometry(0.8, 0.7, 0.8), plinthMat);
      manifold.position.y = 0.35;
      cg.add(manifold);

      const portMat = new THREE.MeshStandardMaterial({
        color: spec.color,
        emissive: spec.color,
        emissiveIntensity: 0.85,
        metalness: 0.5,
        roughness: 0.25,
      });
      const portRing = new THREE.Mesh(new THREE.TorusGeometry(0.28, 0.04, 8, 20), portMat);
      portRing.position.set(0, 0.45, 0.42);
      cg.add(portRing);

      // Fiber optic guide tube toward center
      const tubeMesh = new THREE.Mesh(
        new THREE.CylinderGeometry(0.035, 0.035, dist - 1.5, 8),
        steelMat
      );
      tubeMesh.rotation.x = Math.PI / 2;
      tubeMesh.position.set(0, 0.32, (dist - 1.5) * 0.5);
      cg.add(tubeMesh);

      const pulse = new THREE.Mesh(new THREE.SphereGeometry(0.09, 12, 12), portMat);
      ingestGroup.add(pulse);
      conduitPulses.push({ mesh: pulse, ang, speed: 0.8 + idx * 0.15 });

      const collider = new THREE.Mesh(
        new THREE.BoxGeometry(1.0, 1.1, 1.0),
        new THREE.MeshBasicMaterial({ visible: false })
      );
      collider.position.y = 0.5;
      collider.layers.set(1);
      collider.userData = { kind: 'conduit', id: spec.id, label: spec.label };
      cg.add(collider);

      ingestGroup.add(cg);
      return { cg, collider };
    });

    // 8. Raycasting Setup (Layer 1 only — shared by hover tooltip & click inspection)
    const raycaster = new THREE.Raycaster();
    raycaster.layers.set(1);
    const pointer = new THREE.Vector2();

    const getRaycastTargets = (): THREE.Object3D[] => {
      const face = propsRef.current.activeFace;
      if (face === 'swarm') return nodeRigs.map((r) => r.collider);
      if (face === 'spatial') return twinRigs.filter((r) => r.predGroup.visible).map((r) => r.collider);
      if (face === 'fintech') return shardVaults.filter((v) => v.group.visible).map((v) => v.collider);
      if (face === 'audit') return personaTowers.map((t) => t.collider);
      if (face === 'ingest') return conduitRigs.map((c) => c.collider);
      return [];
    };

    const resolveHitTarget = (hitObj: THREE.Object3D): SceneInspectionTarget | null => {
      const ud = hitObj.userData;
      if (ud?.nodeId) {
        const found = propsRef.current.nodes.find((n) => n.id === ud.nodeId);
        const stateTag = !found
          ? 'Spatial Twin Node'
          : found.confidenceDecayActive
            ? 'Decay Lockout (>400ms)'
            : found.resetToRealTriggered
              ? 'Drift Reset (>15mm)'
              : found.deadbandSuppressed
                ? 'Suppressed (<=0.8mm)'
                : 'Transmitting';
        return {
          kind: 'node',
          id: ud.nodeId,
          label: found?.label || ud.nodeId,
          summary: found
            ? `${stateTag} · Δ ${found.deviationMm}mm · ${found.octreeCell}`
            : 'Spatial Twin Node',
        };
      }
      if (typeof ud?.shardIndex === 'number') {
        const shardName = `b${ud.shardIndex}`;
        const locksInShard = Object.values(propsRef.current.activeLocks).filter(
          (l) => l.shardId === shardName
        );
        const ownerPreview =
          locksInShard.length > 0
            ? `Owner: ${locksInShard[0].clientId.slice(0, 22)}${locksInShard.length > 1 ? ` (+${locksInShard.length - 1})` : ''}`
            : 'Unowned · Available';
        const leaseLabel = locksInShard.length === 1 ? '1 active lease' : `${locksInShard.length} active leases`;
        return {
          kind: 'shard',
          id: shardName,
          label: `Shard Bucket ${shardName}`,
          summary: `${leaseLabel} · ${ownerPreview}`,
        };
      }
      if (ud?.kind === 'persona') {
        const op = propsRef.current.latestAudit?.opinions.find((o) => o.persona === ud.id);
        const actor = propsRef.current.latestAudit?.actorId;
        const ownerSuffix = actor ? ` · Actor: ${actor}` : ' · Owner: 3-Persona Quorum';
        return {
          kind: 'persona',
          id: ud.id,
          label: ud.label,
          summary: op
            ? `${op.stance} (${Math.round(op.confidence * 100)}%)${ownerSuffix} — ${op.rationale}`
            : `3-Persona Verifier · Ready${ownerSuffix}`,
        };
      }
      if (ud?.kind === 'conduit') {
        return {
          kind: 'conduit',
          id: ud.id,
          label: ud.label,
          summary: 'Owner: Edge Ingest Router → 24-slot Priority-Weighted Buffer (MCP / SSE / WS)',
        };
      }
      return null;
    };

    const pickTargetAtEvent = (e: PointerEvent): { target: SceneInspectionTarget | null; relX: number; relY: number } => {
      const rect = renderer.domElement.getBoundingClientRect();
      const relX = e.clientX - rect.left;
      const relY = e.clientY - rect.top;
      pointer.x = (relX / Math.max(1, rect.width)) * 2 - 1;
      pointer.y = -(relY / Math.max(1, rect.height)) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(getRaycastTargets(), false);
      if (hits.length === 0) return { target: null, relX, relY };
      return { target: resolveHitTarget(hits[0].object), relX, relY };
    };

    const handlePointerDown = (e: PointerEvent) => {
      const { target } = pickTargetAtEvent(e);
      if (target) {
        setHoverTip(null);
        onSelectRef.current(target);
      }
    };

    let lastHoverCheck = 0;
    const handlePointerMove = (e: PointerEvent) => {
      const now = performance.now();
      if (now - lastHoverCheck < 45) return;
      lastHoverCheck = now;
      const { target, relX, relY } = pickTargetAtEvent(e);
      if (target) {
        renderer.domElement.style.cursor = 'pointer';
        setHoverTip({ x: relX, y: relY, target });
      } else {
        renderer.domElement.style.cursor = 'grab';
        setHoverTip((prev) => (prev ? null : prev));
      }
    };

    const handlePointerLeave = () => {
      renderer.domElement.style.cursor = 'grab';
      setHoverTip(null);
    };

    renderer.domElement.style.cursor = 'grab';
    renderer.domElement.addEventListener('pointerdown', handlePointerDown);
    renderer.domElement.addEventListener('pointermove', handlePointerMove);
    renderer.domElement.addEventListener('pointerleave', handlePointerLeave);

    // 9. WebGL Context Loss & Resize Handlers
    const handleContextLost = (e: Event) => {
      e.preventDefault();
    };
    renderer.domElement.addEventListener('webglcontextlost', handleContextLost);

    const handleResize = () => {
      if (!container) return;
      const w = container.clientWidth;
      const h = Math.max(1, container.clientHeight);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener('resize', handleResize);

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    // 10. Animation & Render Loop (with Software-WebGL afterDraw pacing)
    let frameId = 0;
    let disposed = false;
    const clock = new THREE.Clock();

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) return;
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    function tick() {
      if (disposed) return;
      const delta = Math.min(0.05, clock.getDelta());
      const elapsed = clock.elapsedTime;
      const state = propsRef.current;

      // Smooth damped camera preset transition
      if (cameraAnimRef.current.active) {
        camera.position.x = THREE.MathUtils.damp(camera.position.x, cameraAnimRef.current.pos.x, 5, delta);
        camera.position.y = THREE.MathUtils.damp(camera.position.y, cameraAnimRef.current.pos.y, 5, delta);
        camera.position.z = THREE.MathUtils.damp(camera.position.z, cameraAnimRef.current.pos.z, 5, delta);
        controls.target.x = THREE.MathUtils.damp(controls.target.x, cameraAnimRef.current.target.x, 5, delta);
        controls.target.y = THREE.MathUtils.damp(controls.target.y, cameraAnimRef.current.target.y, 5, delta);
        controls.target.z = THREE.MathUtils.damp(controls.target.z, cameraAnimRef.current.target.z, 5, delta);
        if (camera.position.distanceTo(cameraAnimRef.current.pos) < 0.03) {
          cameraAnimRef.current.active = false;
        }
      }
      controls.update();

      // Rotate central Triad core smoothly
      if (state.isRunning) {
        coreKernel.rotation.y += delta * 0.7;
        coreKernel.rotation.x += delta * 0.25;
        gimbalRing1.rotation.y -= delta * 0.45;
        gimbalRing1.rotation.z = Math.sin(elapsed * 0.7) * 0.35;
      }

      // Update 24-Slot Priority-Weighted Ring Buffer segments
      for (let s = 0; s < 24; s++) {
        const slot = state.ringBuffer[s];
        const rig = ringSlots[s];
        if (slot) {
          rig.mesh.position.y = THREE.MathUtils.damp(rig.mesh.position.y, 0.22 + Math.min(0.35, slot.energy * 0.15), 10, delta);
          _color.setHex(slot.isImpulse ? 0x22d3ee : 0x10b981);
          rig.mat.emissive.copy(_color);
          rig.mat.emissiveIntensity = slot.isImpulse ? 1.25 : 0.75;
        } else {
          rig.mesh.position.y = THREE.MathUtils.damp(rig.mesh.position.y, 0.12, 8, delta);
          rig.mat.emissive.setHex(0x0f172a);
          rig.mat.emissiveIntensity = 0.2;
        }
      }

      // Toggle face visibility cleanly without teardown
      swarmGroup.visible = state.activeFace === 'swarm';
      fintechGroup.visible = state.activeFace === 'fintech';
      spatialGroup.visible = state.activeFace === 'spatial';
      auditGroup.visible = state.activeFace === 'audit';
      ingestGroup.visible = state.activeFace === 'ingest';

      // Face 1: Update Swarm Robotics nodes
      if (swarmGroup.visible) {
        const visibleCount = Math.min(MAX_RENDERED_NODES, state.nodes.length);
        const posAttr = beamGeo.attributes.position as THREE.BufferAttribute;
        for (let i = 0; i < MAX_RENDERED_NODES; i++) {
          const rig = nodeRigs[i];
          if (i < visibleCount) {
            const n = state.nodes[i];
            rig.group.visible = true;
            rig.collider.userData = { nodeId: n.id };

            rig.group.position.x = THREE.MathUtils.damp(rig.group.position.x, n.pPred.x, 12, delta);
            rig.group.position.y = THREE.MathUtils.damp(rig.group.position.y, n.pPred.y, 12, delta);
            rig.group.position.z = THREE.MathUtils.damp(rig.group.position.z, n.pPred.z, 12, delta);

            if (state.isRunning && !n.confidenceDecayActive) {
              for (let r = 0; r < rig.rotors.length; r++) {
                rig.rotors[r].rotation.z += delta * 8;
              }
            }

            if (n.confidenceDecayActive) {
              rig.haloMat.color.setHex(0xf59e0b);
              rig.haloMat.opacity = 0.25;
              rig.emitterMat.emissive.setHex(0xd97706);
            } else if (n.resetToRealTriggered) {
              rig.haloMat.color.setHex(0xf43f5e);
              rig.haloMat.opacity = 0.42;
              rig.emitterMat.emissive.setHex(0xe11d48);
            } else if (n.deadbandSuppressed) {
              rig.haloMat.color.setHex(0x10b981);
              rig.haloMat.opacity = 0.12;
              rig.emitterMat.emissive.setHex(0x059669);
            } else {
              rig.haloMat.color.setHex(0x22d3ee);
              rig.haloMat.opacity = 0.34;
              rig.emitterMat.emissive.setHex(0x06b6d4);
            }

            // Transmission beam active only when exceeding 0.8mm deadband
            if (!n.deadbandSuppressed) {
              posAttr.setXYZ(i * 2, rig.group.position.x, rig.group.position.y, rig.group.position.z);
              posAttr.setXYZ(i * 2 + 1, 0, 0.95, 0);
            } else {
              posAttr.setXYZ(i * 2, 0, -10, 0);
              posAttr.setXYZ(i * 2 + 1, 0, -10, 0);
            }
          } else {
            rig.group.visible = false;
            posAttr.setXYZ(i * 2, 0, -10, 0);
            posAttr.setXYZ(i * 2 + 1, 0, -10, 0);
          }
        }
        posAttr.needsUpdate = true;
      }

      // Face 2: Fintech Concurrency Shard Vaults
      if (fintechGroup.visible) {
        const displayShards = Math.min(MAX_SHARDS, Math.max(1, state.shardCount));
        const locksList = Object.values(state.activeLocks);
        const nowMs = Date.now();

        for (let i = 0; i < MAX_SHARDS; i++) {
          const v = shardVaults[i];
          if (i < displayShards) {
            v.group.visible = true;
            const ang = (i / displayShards) * Math.PI * 2;
            const rad = displayShards > 4 ? 3.8 : 2.9;
            v.group.position.set(Math.cos(ang) * rad, 0, Math.sin(ang) * rad);
            v.group.scale.setScalar(displayShards > 4 ? 0.68 : 1.0);

            const shardKey = `b${i}`;
            const activeInShard = locksList.filter((l) => l.shardId === shardKey);
            if (activeInShard.length > 0) {
              const topLock = activeInShard[0];
              const pct = Math.max(0.08, (topLock.expiresAt - nowMs) / Math.max(1, topLock.durationMax));
              v.leaseBar.scale.y = THREE.MathUtils.damp(v.leaseBar.scale.y, 0.25 + pct * 1.4, 8, delta);
              v.ringMat.color.setHex(0xf59e0b);
              v.ringMat.emissive.setHex(0xd97706);
              v.leaseMat.emissive.setHex(0x06b6d4);
              if (state.isRunning) v.collar.rotation.z += delta * 2.2;
            } else {
              v.leaseBar.scale.y = THREE.MathUtils.damp(v.leaseBar.scale.y, 0.12, 8, delta);
              v.ringMat.color.setHex(0x10b981);
              v.ringMat.emissive.setHex(0x059669);
              v.leaseMat.emissive.setHex(0x0f172a);
            }
          } else {
            v.group.visible = false;
          }
        }
        legacyMonolith.rotation.y = Math.sin(elapsed * 0.5) * 0.25;
      }

      // Face 3: Spatial Compute Head-Tracking Twins, Heatmap, Octree & Sparse Merkle DAG
      if (spatialGroup.visible) {
        merkleRootMesh.rotation.y += delta * 0.9;
        const activeCells = new Set(state.nodes.filter((n) => !n.deadbandSuppressed).map((n) => n.octreeCell));
        for (let b = 0; b < octreeBoxes.length; b++) {
          const ob = octreeBoxes[b];
          const lit = state.octreeQueryActive || activeCells.has(ob.key);
          ob.mat.color.setHex(lit ? 0x22d3ee : 0x1e293b);
          ob.mat.opacity = lit ? 0.45 : 0.14;
        }
        for (let m = 0; m < merkleLeaves.length; m++) {
          const n = state.nodes[m];
          const leaf = merkleLeaves[m];
          if (n && !n.deadbandSuppressed) {
            leaf.mat.color.setHex(0x22d3ee);
            leaf.mat.emissive.setHex(0x0891b2);
            leaf.mat.emissiveIntensity = 1.1;
          } else {
            leaf.mat.color.setHex(0x334155);
            leaf.mat.emissive.setHex(0x0f172a);
            leaf.mat.emissiveIntensity = 0.2;
          }

          // Update Spatial Delta Heatmap wedge tile
          const wedge = heatmapWedges[m];
          if (wedge) {
            if (!n) {
              wedge.mat.color.setHex(0x0f172a);
              wedge.mat.opacity = 0.08;
            } else if (n.resetToRealTriggered || n.deviationMm >= 8) {
              wedge.mat.color.setHex(0xf43f5e);
              wedge.mat.opacity = 0.34;
            } else if (!n.deadbandSuppressed) {
              wedge.mat.color.setHex(0x22d3ee);
              wedge.mat.opacity = 0.26;
            } else {
              wedge.mat.color.setHex(0x10b981);
              wedge.mat.opacity = 0.14;
            }
          }
        }

        // Update 8 Digital Twin Head-Tracking Coherence Pairs & Delta Vectors
        const twinPosAttr = twinDeltaGeo.attributes.position as THREE.BufferAttribute;
        const twinColAttr = twinDeltaGeo.attributes.color as THREE.BufferAttribute;
        const visibleTwins = Math.min(MAX_TWIN_PAIRS, state.nodes.length);

        for (let t = 0; t < MAX_TWIN_PAIRS; t++) {
          const rig = twinRigs[t];
          if (t < visibleTwins) {
            const n = state.nodes[t];
            rig.realGroup.visible = true;
            rig.predGroup.visible = true;
            rig.collider.userData = { nodeId: n.id };

            rig.realGroup.position.set(n.pReal.x, n.pReal.y, n.pReal.z);
            rig.predGroup.position.x = THREE.MathUtils.damp(rig.predGroup.position.x, n.pPred.x, 12, delta);
            rig.predGroup.position.y = THREE.MathUtils.damp(rig.predGroup.position.y, n.pPred.y, 12, delta);
            rig.predGroup.position.z = THREE.MathUtils.damp(rig.predGroup.position.z, n.pPred.z, 12, delta);

            _vec3A.set(0, rig.predGroup.position.y, 0);
            rig.predGroup.lookAt(_vec3A);
            rig.realGroup.lookAt(_vec3A);

            if (n.confidenceDecayActive) {
              _color.setHex(0xf59e0b);
              rig.visorMat.emissive.setHex(0xd97706);
            } else if (n.resetToRealTriggered) {
              _color.setHex(0xf43f5e);
              rig.visorMat.emissive.setHex(0xe11d48);
            } else if (n.deadbandSuppressed) {
              _color.setHex(0x10b981);
              rig.visorMat.emissive.setHex(0x059669);
            } else {
              _color.setHex(0x22d3ee);
              rig.visorMat.emissive.setHex(0x0891b2);
            }
            rig.realMat.color.copy(_color);

            twinPosAttr.setXYZ(t * 2, rig.realGroup.position.x, rig.realGroup.position.y, rig.realGroup.position.z);
            twinPosAttr.setXYZ(t * 2 + 1, rig.predGroup.position.x, rig.predGroup.position.y, rig.predGroup.position.z);
            twinColAttr.setXYZ(t * 2, _color.r, _color.g, _color.b);
            twinColAttr.setXYZ(t * 2 + 1, _color.r, _color.g, _color.b);
          } else {
            rig.realGroup.visible = false;
            rig.predGroup.visible = false;
            twinPosAttr.setXYZ(t * 2, 0, -10, 0);
            twinPosAttr.setXYZ(t * 2 + 1, 0, -10, 0);
          }
        }
        twinPosAttr.needsUpdate = true;
        twinColAttr.needsUpdate = true;
      }

      // Face 4: Audit Arena 3-Persona Towers, Consensus Beams & Ground-Truth Crystal
      if (auditGroup.visible) {
        if (state.isRunning) {
          auditCrystal.rotation.y += delta * 0.9;
          auditOrbitRing.rotation.z = Math.sin(elapsed * 0.8) * 0.35;
        }
        const quarantined = state.latestAudit?.verdict === 'QUARANTINED' || state.latestAudit?.verdict === 'REJECTED';
        auditCrystalMat.color.setHex(quarantined ? 0xf59e0b : 0x10b981);
        auditCrystalMat.emissive.setHex(quarantined ? 0xd97706 : 0x059669);

        const abPos = auditBeamGeo.attributes.position as THREE.BufferAttribute;
        const abCol = auditBeamGeo.attributes.color as THREE.BufferAttribute;

        personaTowers.forEach((pt, idx) => {
          const op = state.latestAudit?.opinions.find((o) => o.persona === pt.spec.id);
          const by = 2.65 + Math.sin(elapsed * 2.2 + idx * 1.3) * 0.1;
          pt.beacon.position.y = by;
          pt.beacon.rotation.y += delta * 1.1;

          let hex = 0x10b981;
          if (op?.stance === 'BLOCK') {
            hex = 0xf43f5e;
            pt.beaconMat.color.setHex(0xf43f5e);
            pt.beaconMat.emissive.setHex(0xe11d48);
          } else if (op?.stance === 'WARN') {
            hex = 0xf59e0b;
            pt.beaconMat.color.setHex(0xf59e0b);
            pt.beaconMat.emissive.setHex(0xd97706);
          } else {
            hex = pt.spec.color;
            pt.beaconMat.color.setHex(pt.spec.color);
            pt.beaconMat.emissive.setHex(pt.spec.color);
          }

          // Beam from persona tower beacon to central Ground-Truth Crystal
          _color.setHex(hex);
          abPos.setXYZ(idx * 2, pt.worldPos.x, by, pt.worldPos.z);
          abPos.setXYZ(idx * 2 + 1, 0, 2.35, 0);
          abCol.setXYZ(idx * 2, _color.r, _color.g, _color.b);
          abCol.setXYZ(idx * 2 + 1, _color.r, _color.g, _color.b);

          // Inter-persona triangle links (segments 3, 4, 5)
          const nextPt = personaTowers[(idx + 1) % 3];
          const nextBy = 2.65 + Math.sin(elapsed * 2.2 + ((idx + 1) % 3) * 1.3) * 0.1;
          const triSeg = 3 + idx;
          abPos.setXYZ(triSeg * 2, pt.worldPos.x, by, pt.worldPos.z);
          abPos.setXYZ(triSeg * 2 + 1, nextPt.worldPos.x, nextBy, nextPt.worldPos.z);
          abCol.setXYZ(triSeg * 2, _color.r, _color.g, _color.b);
          abCol.setXYZ(triSeg * 2 + 1, _color.r, _color.g, _color.b);
        });
        abPos.needsUpdate = true;
        abCol.needsUpdate = true;
      }

      // Face 5: Ingest Router Conduit Pulses
      if (ingestGroup.visible && state.isRunning) {
        conduitPulses.forEach((cp, idx) => {
          const t = (elapsed * cp.speed + idx * 0.25) % 1;
          const r = THREE.MathUtils.lerp(3.3, 1.35, t);
          cp.mesh.position.set(Math.cos(cp.ang) * r, 0.34, Math.sin(cp.ang) * r);
        });
      }

      // Permanent Recurring December 3D Winter Atmosphere & Snow Accumulation
      seasonalAtmosphere.update(delta, elapsed);
      if (seasonalOptsRef.current.winterEnabled && elapsed - lastSnowHudSync >= 1.0) {
        lastSnowHudSync = elapsed;
        setSnowDepthCm(seasonalAtmosphere.getSnowDepthCm());
      }

      renderer.render(scene, camera);

      if (isSoftwareGl) afterDraw(tick);
      else frameId = requestAnimationFrame(tick);
    }

    tick();

    return () => {
      disposed = true;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      window.removeEventListener('resize', handleResize);
      controls.removeEventListener('start', handleControlStart);
      renderer.domElement.removeEventListener('pointerdown', handlePointerDown);
      renderer.domElement.removeEventListener('pointermove', handlePointerMove);
      renderer.domElement.removeEventListener('pointerleave', handlePointerLeave);
      renderer.domElement.removeEventListener('webglcontextlost', handleContextLost);
      controls.dispose();
      seasonalAtmosphere.dispose();
      seasonalRef.current = null;
      floorTex.dispose();
      contactShadowTex.dispose();
      scene.traverse((obj) => {
        if ((obj as THREE.Mesh).isMesh || (obj as THREE.LineSegments).isLineSegments) {
          const item = obj as THREE.Mesh | THREE.LineSegments;
          item.geometry.dispose();
          if (Array.isArray(item.material)) item.material.forEach((mat) => mat.dispose());
          else item.material.dispose();
        }
      });
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  return (
    <div className="w-full h-full relative select-none">
      <div
        ref={mountRef}
        className="w-full h-full"
        aria-label="Triad 3D Spatial Telemetry and Concurrency Viewport"
      />

      {/* Recurring December Winter Atmosphere & Christmas Day Controls (3D Viewport Only) */}
      {inDecember && (
        <div className="pointer-events-auto absolute top-16 right-4 z-20 inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/85 px-2 py-1 text-[11px] font-medium text-slate-200 shadow-lg backdrop-blur-md">
          <button
            type="button"
            onClick={() => setWinterEnabled((v) => !v)}
            title="Toggle December 3D snow & frost atmosphere"
            className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 transition ${
              winterEnabled ? 'bg-sky-500/20 text-sky-300' : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            <Snowflake className="h-3 w-3 text-sky-400" aria-hidden="true" />
            <span className="font-mono text-[10px] tabular-nums">
              {winterEnabled ? `${snowDepthCm.toFixed(1)}cm` : 'Off'}
            </span>
          </button>
          <span className="text-slate-700" aria-hidden="true">|</span>
          <button
            type="button"
            onClick={() => {
              setWinterEnabled(true);
              setChristmasHatPreview((v) => !v);
            }}
            title="Toggle Christmas Day (Dec 25) 3D Santa Hat on the Triad Core Hub"
            className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] transition ${
              christmasHatPreview ? 'bg-rose-500/20 font-semibold text-rose-300' : 'text-slate-300 hover:bg-slate-800'
            }`}
          >
            <span>🎅 Dec 25</span>
          </button>
          <span className="text-slate-700" aria-hidden="true">|</span>
          <button
            type="button"
            onClick={() => setShowGiftModal(true)}
            title="Open VEKLOM Christmas Day Community Pledge & Triad Sovereign Starter Gift Pack"
            className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-emerald-300 hover:bg-emerald-500/15"
          >
            <Gift className="h-3 w-3 text-emerald-400" aria-hidden="true" />
            <span>Gift</span>
          </button>
        </div>
      )}

      {/* Live 3D Hover Inspection Tooltip (Hover -> Glance -> Click for Deeper Look) */}
      {hoverTip && (
        <div
          className="pointer-events-none absolute z-30 max-w-xs rounded-lg border border-cyan-500/40 bg-slate-950/92 px-3 py-2 text-[11px] shadow-xl backdrop-blur-md"
          style={{
            left: Math.min(Math.max(12, hoverTip.x + 14), (mountRef.current?.clientWidth ?? 900) - 270),
            top: Math.min(Math.max(56, hoverTip.y - 12), Math.max(56, (mountRef.current?.clientHeight ?? 600) - 110)),
          }}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-white">{hoverTip.target.label}</span>
            <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[9px] uppercase text-cyan-300">
              {hoverTip.target.kind}
            </span>
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-slate-300 leading-snug">
            {hoverTip.target.summary}
          </div>
          <div className="mt-1 text-[9px] font-medium text-cyan-400">
            Click for deeper look →
          </div>
        </div>
      )}

      {/* At-a-Glance Visual Cue Legend */}
      <div
        className="pointer-events-none absolute bottom-4 left-4 z-20 hidden sm:inline-flex items-center gap-3 rounded-lg border border-slate-700/90 bg-slate-950/95 px-3 py-1.5 font-mono text-[10px] font-medium text-slate-100 shadow-lg backdrop-blur-md"
        aria-label="3D visual status cue legend"
      >
        <span className="inline-flex items-center gap-1.5 text-emerald-300">
          <span className="h-2 w-2 rounded-full bg-emerald-400" aria-hidden="true" />
          Clean
        </span>
        <span className="inline-flex items-center gap-1.5 text-cyan-300">
          <span className="h-2 w-2 rounded-full bg-cyan-400" aria-hidden="true" />
          Active TX
        </span>
        <span className="inline-flex items-center gap-1.5 text-amber-300">
          <span className="h-2 w-2 rounded-full bg-amber-400" aria-hidden="true" />
          Quarantine
        </span>
        <span className="inline-flex items-center gap-1.5 text-rose-300">
          <span className="h-2 w-2 rounded-full bg-rose-500" aria-hidden="true" />
          Blocked
        </span>
      </div>

      {showGiftModal && (
        <HolidayGiftModal
          onClose={() => {
            try {
              localStorage.setItem('veklom_triad_holiday_seen_2026', 'true');
            } catch {
              // ignore
            }
            setShowGiftModal(false);
          }}
        />
      )}
    </div>
  );
};
