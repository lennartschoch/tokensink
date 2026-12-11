// Round dots and rings drawn as GL points: everything in the globe film is made of these.
import * as THREE from "three";

/** Camera distance; dots are sized for this depth. */
export const CZ = 7;

const vertexShader = /* glsl */ `
  attribute vec3 aColor;
  attribute float aSize;
  attribute float aAlpha;
  attribute float aShape;
  uniform float uPR, uTime, uBreath, uScale, uFlat, uFade, uClip, uLeft, uDrift;
  varying vec3 vColor;
  varying float vAlpha, vShape, vPx;
  void main() {
    vec3 p = position;
    // breathing: the globe swells and settles in slow waves
    if (uBreath > 0.001) {
      float n = 0.5 * sin(dot(p, vec3(3.1, 2.7, 1.9)) * 1.7 + uTime * 0.9)
              + 0.5 * sin(dot(p, vec3(-2.3, 1.3, 3.7)) * 2.3 - uTime * 0.6);
      p *= 1.0 + 0.03 * n * uBreath;
    }
    // drift: each point wanders on its own
    if (uDrift > 0.0) {
      vec3 h = fract(sin(vec3(dot(position, vec3(12.9898, 78.233, 37.719)),
                              dot(position, vec3(39.346, 11.135, 83.155)),
                              dot(position, vec3(73.156, 52.235, 9.151)))) * 43758.5453);
      p += uDrift * vec3(sin(uTime * (0.35 + 0.4 * h.x) + 6.2832 * h.y),
                         sin(uTime * (0.3 + 0.4 * h.y) + 6.2832 * h.z),
                         sin(uTime * (0.3 + 0.4 * h.z) + 6.2832 * h.x));
    }
    vec4 mv = modelViewMatrix * vec4(p, 1.0);
    float px = aSize * uPR * uScale * (${CZ.toFixed(1)} / -mv.z);
    gl_PointSize = px;
    vPx = px;
    gl_Position = projectionMatrix * mv;
    vColor = aColor;
    vShape = aShape;
    // points behind the globe's middle are dimmed, unless the scene is flat
    float dz = 1.3 * uScale;
    float depth = smoothstep(${CZ.toFixed(1)} + dz, ${CZ.toFixed(1)} - dz, -mv.z);
    vAlpha = aAlpha * uFade * mix(mix(0.14, 1.0, depth), 1.0, uFlat);
    vec4 wp = modelMatrix * vec4(p, 1.0);
    if (wp.y < uClip) vAlpha = 0.0;
    vAlpha *= smoothstep(uLeft, uLeft + 0.25, wp.x);
  }`;

const fragmentShader = /* glsl */ `
  precision mediump float;
  varying vec3 vColor;
  varying float vAlpha, vShape, vPx;
  void main() {
    vec2 q = gl_PointCoord * 2.0 - 1.0;
    float r = length(q);
    float aa = 2.0 / max(vPx, 1.0);
    float a;
    if (vShape < 0.5) a = 1.0 - smoothstep(1.0 - aa * 1.5, 1.0, r); // dot
    else {                                                           // ring
      float w = aa * 1.2;
      a = (1.0 - smoothstep(0.95 - w, 0.95, r)) * smoothstep(0.95 - w * 2.6, 0.95 - w * 1.4, r);
    }
    a *= vAlpha;
    if (a < 0.004) discard;
    gl_FragColor = vec4(vColor, a);
  }`;

export type PointsMaterial = THREE.ShaderMaterial & {
  uniforms: Record<
    "uPR" | "uTime" | "uBreath" | "uScale" | "uFlat" | "uFade" | "uClip" | "uLeft" | "uDrift",
    THREE.IUniform<number>
  >;
};

export function pointsMaterial({ breath = 0, flat = 0, drift = 0 } = {}) {
  return new THREE.ShaderMaterial({
    uniforms: {
      uPR: { value: Math.min(window.devicePixelRatio || 1, 2) },
      uTime: { value: 0 },
      uBreath: { value: breath },
      uScale: { value: 1 },
      uFlat: { value: flat },
      uFade: { value: 1 },
      uClip: { value: -1e4 },
      uLeft: { value: -1e4 },
      uDrift: { value: drift },
    },
    vertexShader,
    fragmentShader,
    transparent: true,
    depthWrite: false,
  }) as PointsMaterial;
}

/** Per-point data. Shape 0 is a dot, 1 a ring. */
export type PointData = {
  position: Float32Array;
  color: Float32Array;
  size: Float32Array;
  alpha: Float32Array;
  shape: Float32Array;
};

export function pointData(
  n: number,
  init?: { color?: number; size?: number; alpha?: number },
): PointData {
  return {
    position: new Float32Array(n * 3),
    color: new Float32Array(n * 3).fill(init?.color ?? 1),
    size: new Float32Array(n).fill(init?.size ?? 1),
    alpha: new Float32Array(n).fill(init?.alpha ?? 1),
    shape: new Float32Array(n),
  };
}

export function pointsGeometry(d: PointData, dynamic = false) {
  const g = new THREE.BufferGeometry();
  const attr = (a: Float32Array, n: number) => {
    const b = new THREE.BufferAttribute(a, n);
    if (dynamic) b.setUsage(THREE.DynamicDrawUsage);
    return b;
  };
  g.setAttribute("position", attr(d.position, 3));
  g.setAttribute("aColor", attr(d.color, 3));
  g.setAttribute("aSize", attr(d.size, 1));
  g.setAttribute("aAlpha", attr(d.alpha, 1));
  g.setAttribute("aShape", attr(d.shape, 1));
  return g;
}

export function points(d: PointData, material: THREE.Material, dynamic = false) {
  const p = new THREE.Points(pointsGeometry(d, dynamic), material);
  p.frustumCulled = false; // points move far outside their initial bounds
  return p;
}
