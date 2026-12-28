/**
 * Triad by Veklom — Permanent Recurring December 3D Winter Atmosphere & Christmas Day Special
 *
 * - Auto-activates every December (month === 11, Dec 1–31) and shuts off cleanly on Jan 1.
 * - 680 falling 3D snow particles with gentle sinusoidal wind drift (deterministic PRNG, zero Math.random).
 * - Realistic ease-out snow accumulation across the 3D viewport floor (0.8 cm -> capped at 26 cm).
 * - Crystalline icy frost perimeter borders & corner ice shards that gradually crystallize.
 * - On Christmas Day (Dec 25) or preview toggle, mounts a 3D Santa Hat onto the central Triad Core Hub.
 */

import * as THREE from 'three';

export const SNOW_MIN_DEPTH_M = 0.008; // 0.8 cm
export const SNOW_MAX_DEPTH_M = 0.26; // 26.0 cm cap
export const SNOW_PARTICLE_COUNT = 680;

export function isDecemberSeason(date: Date = new Date()): boolean {
  return date.getMonth() === 11;
}

export function isChristmasDay(date: Date = new Date()): boolean {
  return date.getMonth() === 11 && date.getDate() === 25;
}

/**
 * Deterministic Mulberry32 PRNG for reproducible snow particle placement (zero Math.random).
 */
function createDeterministicRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Smooth ease-out snow accumulation curve.
 * Starts at 0.008 m (0.8 cm) and asymptotically approaches 0.26 m (26 cm) without ever exceeding it.
 */
export function advanceSnowDepth(currentDepthM: number, dtSec: number): number {
  const safeCurrent = Math.max(SNOW_MIN_DEPTH_M, Math.min(SNOW_MAX_DEPTH_M, currentDepthM));
  if (dtSec <= 0) return safeCurrent;
  const remaining = SNOW_MAX_DEPTH_M - safeCurrent;
  const delta = remaining * (1 - Math.exp(-0.015 * dtSec));
  return Math.min(SNOW_MAX_DEPTH_M, safeCurrent + delta);
}

/**
 * Builds a 3D Santa Hat (tilted crimson cone, fluffy white brim, and pom-pom).
 */
export function buildChristmasHatMesh(): THREE.Group {
  const hat = new THREE.Group();
  hat.name = 'veklom-christmas-hat';

  const redMat = new THREE.MeshStandardMaterial({
    color: 0xdc2626,
    roughness: 0.65,
    metalness: 0.05,
  });
  const whiteMat = new THREE.MeshStandardMaterial({
    color: 0xf8fafc,
    roughness: 0.9,
    metalness: 0.02,
  });

  // Fluffy white brim
  const brim = new THREE.Mesh(new THREE.TorusGeometry(0.46, 0.12, 12, 24), whiteMat);
  brim.rotation.x = Math.PI / 2;
  brim.position.y = 0.06;
  hat.add(brim);

  // Tilted crimson cone
  const cone = new THREE.Mesh(new THREE.ConeGeometry(0.43, 1.0, 24), redMat);
  cone.position.set(0.06, 0.54, 0);
  cone.rotation.z = -0.22;
  hat.add(cone);

  // Fluffy white pom-pom at the tilted tip
  const pom = new THREE.Mesh(new THREE.SphereGeometry(0.14, 14, 14), whiteMat);
  pom.position.set(0.18, 1.03, 0);
  hat.add(pom);

  return hat;
}

export class SeasonalWinterAtmosphere {
  private readonly root = new THREE.Group();
  private readonly snowPoints: THREE.Points;
  private readonly snowPositions: Float32Array;
  private readonly snowPhases: Float32Array;
  private readonly snowSpeeds: Float32Array;
  private readonly snowBlanket: THREE.Mesh;
  private readonly frostGroup = new THREE.Group();
  private readonly frostMaterials: THREE.MeshStandardMaterial[] = [];
  private readonly christmasHat: THREE.Group;
  private readonly rng = createDeterministicRng(20261225);

  private snowDepthM = SNOW_MIN_DEPTH_M;
  private winterEnabled: boolean;
  private christmasHatEnabled: boolean;

  constructor(
    scene: THREE.Scene,
    heroTargetGroup: THREE.Group,
    options?: { winterEnabled?: boolean; christmasHatEnabled?: boolean; hatY?: number }
  ) {
    this.winterEnabled = options?.winterEnabled ?? isDecemberSeason();
    this.christmasHatEnabled = options?.christmasHatEnabled ?? isChristmasDay();

    this.root.name = 'veklom-seasonal-winter-atmosphere';
    this.root.visible = this.winterEnabled;

    // 1. 680 Falling 3D Snow Particles
    this.snowPositions = new Float32Array(SNOW_PARTICLE_COUNT * 3);
    this.snowPhases = new Float32Array(SNOW_PARTICLE_COUNT);
    this.snowSpeeds = new Float32Array(SNOW_PARTICLE_COUNT);
    for (let i = 0; i < SNOW_PARTICLE_COUNT; i += 1) {
      this.snowPositions[i * 3] = (this.rng() - 0.5) * 24;
      this.snowPositions[i * 3 + 1] = this.rng() * 12;
      this.snowPositions[i * 3 + 2] = (this.rng() - 0.5) * 20;
      this.snowPhases[i] = this.rng() * Math.PI * 2;
      this.snowSpeeds[i] = 0.72 + this.rng() * 0.92;
    }
    const snowGeo = new THREE.BufferGeometry();
    snowGeo.setAttribute('position', new THREE.BufferAttribute(this.snowPositions, 3));
    const snowMat = new THREE.PointsMaterial({
      color: 0xe0f2fe,
      size: 0.1,
      transparent: true,
      opacity: 0.85,
      depthWrite: false,
    });
    this.snowPoints = new THREE.Points(snowGeo, snowMat);
    this.root.add(this.snowPoints);

    // 2. Undulating 3D Snow-Drift Blanket on the Floor
    const blanketGeo = new THREE.PlaneGeometry(22, 18, 28, 22);
    blanketGeo.rotateX(-Math.PI / 2);
    const pos = blanketGeo.attributes.position;
    for (let i = 0; i < pos.count; i += 1) {
      const x = pos.getX(i);
      const z = pos.getZ(i);
      const drift = Math.sin(x * 0.45) * 0.05 + Math.cos(z * 0.5) * 0.04;
      pos.setY(i, Math.max(0, drift + 0.05));
    }
    blanketGeo.computeVertexNormals();
    const blanketMat = new THREE.MeshStandardMaterial({
      color: 0xe2e8f0,
      roughness: 0.88,
      metalness: 0.04,
      transparent: true,
      opacity: 0.32,
    });
    this.snowBlanket = new THREE.Mesh(blanketGeo, blanketMat);
    this.snowBlanket.position.y = 0.005;
    this.snowBlanket.scale.y = this.snowDepthM / SNOW_MAX_DEPTH_M;
    this.root.add(this.snowBlanket);

    // 3. Crystalline Icy Frost Perimeter Borders & Corner Ice Shards
    const iceMat = new THREE.MeshStandardMaterial({
      color: 0xbae6fd,
      emissive: 0x38bdf8,
      emissiveIntensity: 0.18,
      roughness: 0.18,
      metalness: 0.25,
      transparent: true,
      opacity: 0.32,
    });
    this.frostMaterials.push(iceMat);

    const corners: [number, number][] = [
      [-8.5, -6.5],
      [8.5, -6.5],
      [-8.5, 6.5],
      [8.5, 6.5],
    ];
    for (const [cx, cz] of corners) {
      const shard = new THREE.Mesh(new THREE.OctahedronGeometry(0.48, 0), iceMat);
      shard.position.set(cx, 0.24, cz);
      shard.scale.set(0.8, 1.5, 0.8);
      shard.rotation.y = Math.atan2(cz, cx);
      this.frostGroup.add(shard);
    }

    const borderNorth = new THREE.Mesh(new THREE.BoxGeometry(17.5, 0.05, 0.22), iceMat);
    borderNorth.position.set(0, 0.025, -6.6);
    const borderSouth = borderNorth.clone();
    borderSouth.position.set(0, 0.025, 6.6);
    this.frostGroup.add(borderNorth, borderSouth);
    this.root.add(this.frostGroup);

    scene.add(this.root);

    // 4. Christmas Day 3D Santa Hat mounted atop the central Triad Core Hub
    this.christmasHat = buildChristmasHatMesh();
    this.christmasHat.position.set(0, options?.hatY ?? 1.56, 0);
    this.christmasHat.visible = this.winterEnabled && this.christmasHatEnabled;
    heroTargetGroup.add(this.christmasHat);
  }

  public setOptions(opts: { winterEnabled?: boolean; christmasHatEnabled?: boolean }): void {
    if (typeof opts.winterEnabled === 'boolean') {
      this.winterEnabled = opts.winterEnabled;
      this.root.visible = this.winterEnabled;
    }
    if (typeof opts.christmasHatEnabled === 'boolean') {
      this.christmasHatEnabled = opts.christmasHatEnabled;
    }
    this.christmasHat.visible = this.winterEnabled && this.christmasHatEnabled;
  }

  public getSnowDepthCm(): number {
    return Number((this.snowDepthM * 100).toFixed(1));
  }

  public update(dtSec: number, elapsedSec: number): void {
    if (!this.winterEnabled) return;

    const posAttr = this.snowPoints.geometry.getAttribute('position') as THREE.BufferAttribute;
    for (let i = 0; i < SNOW_PARTICLE_COUNT; i += 1) {
      let x = this.snowPositions[i * 3];
      let y = this.snowPositions[i * 3 + 1];
      let z = this.snowPositions[i * 3 + 2];

      y -= this.snowSpeeds[i] * dtSec;
      x += Math.sin(elapsedSec * 0.7 + this.snowPhases[i]) * 0.32 * dtSec;
      z += Math.cos(elapsedSec * 0.55 + this.snowPhases[i]) * 0.22 * dtSec;

      if (y < 0.05) {
        y = 11.5 + this.rng() * 1.5;
        x = (this.rng() - 0.5) * 24;
        z = (this.rng() - 0.5) * 20;
      }
      this.snowPositions[i * 3] = x;
      this.snowPositions[i * 3 + 1] = y;
      this.snowPositions[i * 3 + 2] = z;
    }
    posAttr.needsUpdate = true;

    this.snowDepthM = advanceSnowDepth(this.snowDepthM, dtSec);
    const progress = (this.snowDepthM - SNOW_MIN_DEPTH_M) / (SNOW_MAX_DEPTH_M - SNOW_MIN_DEPTH_M);
    this.snowBlanket.scale.y = Math.max(0.06, this.snowDepthM / SNOW_MAX_DEPTH_M);
    for (const mat of this.frostMaterials) {
      mat.opacity = 0.26 + progress * 0.44;
    }
    this.frostGroup.scale.y = 0.55 + progress * 0.65;

    if (this.christmasHat.visible) {
      this.christmasHat.rotation.y = Math.sin(elapsedSec * 0.9) * 0.14;
    }
  }

  public dispose(): void {
    this.snowPoints.geometry.dispose();
    (this.snowPoints.material as THREE.Material).dispose();
    this.snowBlanket.geometry.dispose();
    (this.snowBlanket.material as THREE.Material).dispose();
    this.frostGroup.traverse((obj) => {
      if ((obj as THREE.Mesh).isMesh) {
        (obj as THREE.Mesh).geometry.dispose();
      }
    });
    this.frostMaterials.forEach((m) => m.dispose());
    this.christmasHat.traverse((obj) => {
      if ((obj as THREE.Mesh).isMesh) {
        (obj as THREE.Mesh).geometry.dispose();
        const mat = (obj as THREE.Mesh).material;
        if (Array.isArray(mat)) mat.forEach((m) => m.dispose());
        else mat.dispose();
      }
    });
    this.root.parent?.remove(this.root);
    this.christmasHat.parent?.remove(this.christmasHat);
  }
}
