// The dark film, one continuous animation driven by scroll:
//   1. a globe of your services, probed by red dots that bounce off it;
//   2. a green decoy appears and lures the probes away;
//   3. the decoy splits into five traps;
//   4. the globe becomes a staircase that the probes climb and fall off, endlessly;
//   5. the view follows the cliff down into a cloud the falling probes bounce off.
import * as THREE from "three";
import { approach, clamp01, easeInOutCubic, easeInOutQuad, lerp } from "@/lib/math";
import { holdRange, prefersReducedMotion } from "@/lib/scroll";
import { CZ, pointData, points, pointsMaterial } from "./points";
import { createRenderer, disposeScene } from "./renderer";

export type FilmElements = {
  /** The panel the globe is drawn into. */
  host: HTMLElement;
  /** Number tags shown beside the five traps. */
  labels: HTMLElement[];
  /** The four pinned chapters: threat, decoy, traps, staircase. Each stage plays between two of them. */
  chapters: HTMLElement[];
  /** The closing section and its copy, which the cloud rises behind. */
  cloud: HTMLElement;
  cloudCopy: HTMLElement;
  /** Marks the right-hand grid column (desktop), where the globe is centred. */
  column: HTMLElement;
  /** The left-hand text column (desktop), which the animation stays clear of. */
  texts: HTMLElement;
};

const FOV = 35;
const PAPER = new THREE.Color(0xffffff);
const RED = new THREE.Color(0xe0241f);
const GREEN = new THREE.Color(0x1fd16b);
const GOLDEN = Math.PI * (3 - Math.sqrt(5));

type Mode = "in" | "out" | "skim" | "decoy" | "climb" | "fall";
type Probe = {
  ai: boolean; // AI agents linger and crawl along the surface; scanners bounce off
  p: THREE.Vector3;
  v: THREE.Vector3;
  mode: Mode;
  aim: THREE.Vector3;
  speed: number;
  swirl: number;
  axis: THREE.Vector3;
  out: number;
  skim: number;
  skimAxis: THREE.Vector3;
  trail: THREE.Vector3[];
  trailT: number;
  life: number;
  trap: number;
  lure: number; // decoy progress at which this probe is lured
  stair: number; // staircase progress at which it starts climbing
  cs: number; // distance along the climb
  cv: number; // climb speed
  wait: number;
  orb: number;
  orbAxis: THREE.Vector3;
  ang: number;
  dive: number;
  diving: number;
};
type Ring = { p: THREE.Vector3; t: number; max: number; c: THREE.Color };

const rand = (a = 0, b = 1) => a + Math.random() * (b - a);
const randDir = () => {
  const u = rand(-1, 1);
  const t = rand(0, Math.PI * 2);
  const q = Math.sqrt(1 - u * u);
  return new THREE.Vector3(q * Math.cos(t), u, q * Math.sin(t));
};
const near = (d: THREE.Vector3, spread: number) =>
  d.clone().add(randDir().multiplyScalar(spread)).normalize();
/** Deterministic random numbers, so the staircase and cliff look the same on every visit. */
const seeded = (seed: number) => {
  let s = seed;
  return () => (s = (s * 16807) % 2147483647) / 2147483647;
};
/** Evenly spread points on a sphere. */
const fib = (i: number, n: number, r: number, off: number) => {
  const y = 1 - ((i + 0.5) / n) * 2;
  const rad = Math.sqrt(1 - y * y);
  const th = GOLDEN * i + off;
  return new THREE.Vector3(Math.cos(th) * rad * r, y * r, Math.sin(th) * rad * r);
};

type Polyline = { pts: [number, number][]; len: number[] };
const polyline = (pts: [number, number][]): Polyline => {
  const len = [0];
  for (let i = 1; i < pts.length; i++) {
    len.push(len[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]));
  }
  return { pts, len };
};
const total = (l: Polyline) => l.len[l.len.length - 1];
const along = ({ pts, len }: Polyline, d: number, out: THREE.Vector3) => {
  d = Math.max(0, Math.min(len[len.length - 1], d));
  let i = 1;
  while (i < len.length - 1 && len[i] < d) i++;
  const k = (d - len[i - 1]) / Math.max(1e-6, len[i] - len[i - 1]);
  return out.set(
    pts[i - 1][0] + (pts[i][0] - pts[i - 1][0]) * k,
    pts[i - 1][1] + (pts[i][1] - pts[i - 1][1]) * k,
    0,
  );
};

export function mountGlobe(el: FilmElements) {
  const { host } = el;
  const renderer = createRenderer(0x0b0b0c);
  if (!renderer) return null;
  host.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  const cam = new THREE.PerspectiveCamera(FOV, 1, 0.1, 100);
  cam.position.z = CZ;
  const root = new THREE.Group();
  const spin = new THREE.Group();
  root.add(spin);
  scene.add(root);

  // ---------- The globe: your services ----------
  const OUTER = 1900;
  const INNER = 520;
  const CN = OUTER + INNER;
  const core = pointData(CN);
  const normals: THREE.Vector3[] = [];
  for (let i = 0; i < CN; i++) {
    const outer = i < OUTER;
    const v = outer ? fib(i, OUTER, 1, 0) : fib(i - OUTER, INNER, 0.6, 1.3);
    core.position.set([v.x, v.y, v.z], i * 3);
    core.size[i] = outer ? 2.3 : 1.8;
    core.alpha[i] = outer ? 0.55 : 0.22;
    normals.push(v.clone().normalize());
  }
  const heat = new Float32Array(CN);

  // ---------- Staircase: where the globe's points go ----------
  const ST = { floor: -1.7, x0: -1.9, w: 0.42, rise: 0.45, n: 6, bottom: -6, left: -3.0 };
  const xTop = ST.x0 + ST.n * ST.w;
  const yTop = ST.floor + ST.n * ST.rise;
  const GOAL = new THREE.Vector3(xTop + 0.62, yTop + 0.42, 0);
  const outlinePts: [number, number][] = [
    [ST.left, ST.floor],
    [ST.x0, ST.floor],
  ];
  const climbPts: [number, number][] = [
    [-3.6, ST.floor + 0.07],
    [ST.x0 - 0.04, ST.floor + 0.07],
  ];
  for (let k = 0; k < ST.n; k++) {
    const x = ST.x0 + k * ST.w;
    const y = ST.floor + (k + 1) * ST.rise;
    outlinePts.push([x, y], [x + ST.w, y]);
    climbPts.push([x - 0.04, y + 0.07], [x + ST.w - 0.02, y + 0.07]);
  }
  outlinePts.push([xTop, ST.bottom]);
  const outline = polyline(outlinePts);
  const climb = polyline(climbPts);
  const stepTop = (x: number) =>
    x < ST.x0 ? ST.floor : ST.floor + Math.min(ST.n, Math.floor((x - ST.x0) / ST.w) + 1) * ST.rise;

  const sphere = core.position.slice();
  const stairs = new Float32Array(CN * 3);
  const delay = new Float32Array(CN);
  const alphaSphere = core.alpha.slice();
  const alphaStairs = core.alpha.slice();
  {
    const r = seeded(7);
    const v = new THREE.Vector3();
    for (let i = 0; i < OUTER; i++) {
      // the outline, two rows thick
      along(outline, ((i >> 1) / (OUTER / 2)) * total(outline), v);
      const inset = (i & 1) * 0.035;
      stairs.set([v.x + inset * 0.7, v.y - inset, (r() - 0.5) * 0.04], i * 3);
    }
    for (let i = OUTER; i < CN; i++) {
      // a sparse fill inside the steps
      let x: number;
      let y: number;
      do {
        x = ST.left + r() * (xTop - ST.left);
        y = ST.bottom + r() * (yTop - ST.bottom);
      } while (y > stepTop(x) - 0.08);
      stairs.set([x, y, (r() - 0.5) * 0.06], i * 3);
      alphaStairs[i] = core.alpha[i] * clamp01((y + 3.8) / 1.6);
    }
    for (let i = 0; i < CN; i++) delay[i] = r() * 0.45;
  }
  const coreMat = pointsMaterial({ breath: 1 });
  const corePoints = points(core, coreMat);
  spin.add(corePoints);
  let morphed = 0;
  const morph = (k: number) => {
    if (Math.abs(k - morphed) < 1e-4) return;
    morphed = k;
    for (let i = 0; i < CN; i++) {
      const q = easeInOutCubic(clamp01(k * 1.45 - delay[i]));
      for (let j = 0; j < 3; j++) {
        core.position[i * 3 + j] = lerp(sphere[i * 3 + j], stairs[i * 3 + j], q);
      }
      core.alpha[i] = lerp(alphaSphere[i], alphaStairs[i], q);
    }
    corePoints.geometry.attributes.position.needsUpdate = true;
    corePoints.geometry.attributes.aAlpha.needsUpdate = true;
  };

  // ---------- The cliff keeps going far below the screen ----------
  // same spacing, row inset and depth jitter as the staircase outline, so the line reads as one
  const cliffMat = pointsMaterial({ flat: 1 });
  const cliff = (() => {
    const gap = total(outline) / (OUTER / 2);
    const r = seeded(11);
    const n = Math.round(40 / gap) * 2;
    const d = pointData(n, { size: 2.3, alpha: 0.55 });
    for (let i = 0; i < n; i++) {
      const inset = (i & 1) * 0.035;
      d.position.set(
        [xTop + inset * 0.7, ST.bottom - ((i >> 1) + 0.5) * gap - inset, (r() - 0.5) * 0.04],
        i * 3,
      );
    }
    return points(d, cliffMat);
  })();
  cliff.visible = false;
  spin.add(cliff);

  // ---------- The cloud: globe-style points on a cluster of flattened lobes (unit width) ----------
  const LOBES = [
    [-0.32, -0.04, 0.2],
    [-0.12, 0.08, 0.27],
    [0.13, 0.1, 0.25],
    [0.34, -0.02, 0.19],
    [-0.47, -0.11, 0.12],
    [0.49, -0.11, 0.12],
    [0, -0.1, 0.22],
    [-0.26, -0.13, 0.15],
    [0.26, -0.13, 0.15],
  ];
  const CL_BOTTOM = -0.2;
  const CL_ZS = 0.45;
  const CL_MID = 0.07;
  const cloudMat = pointsMaterial({ flat: 1, drift: 0.012 });
  const cloud = new THREE.Group();
  scene.add(cloud);
  {
    const P: number[] = [];
    const area = LOBES.reduce((a, l) => a + l[2] * l[2], 0);
    LOBES.forEach(([lx, ly, lr], li) => {
      const n = Math.round((4200 * lr * lr) / area);
      for (let i = 0; i < n; i++) {
        const v = fib(i, n, lr, li * 0.7);
        const x = lx + v.x;
        const y = ly + v.y;
        const z = v.z * CL_ZS;
        if (y < CL_BOTTOM) continue;
        const hidden = LOBES.some(
          ([mx, my, mr], k) =>
            k !== li && (x - mx) ** 2 + (y - my) ** 2 + (z / CL_ZS) ** 2 < mr * mr * 0.97,
        );
        if (!hidden) P.push(x, y, z);
      }
    });
    const d = pointData(P.length / 3, { size: 2.1 });
    d.position.set(P);
    for (let i = 0; i < d.alpha.length; i++) {
      d.alpha[i] = 0.24 + 0.16 * Math.max(0, P[i * 3 + 2] / (0.27 * CL_ZS)); // front a touch brighter
    }
    cloud.add(points(d, cloudMat));
    cloud.visible = false;
  }
  let cloudScale = 4;
  let cloudA = 0;
  /** Highest point of the cloud's outline at world x, or -1e4 outside it. */
  const cloudTop = (wx: number) => {
    if (cloudA < 0.05) return -1e4;
    let best = -1e4;
    for (const [lx, ly, lr] of LOBES) {
      const r = lr * cloudScale;
      const dx = wx - (cloud.position.x + lx * cloudScale);
      if (Math.abs(dx) < r)
        best = Math.max(best, cloud.position.y + ly * cloudScale + Math.sqrt(r * r - dx * dx));
    }
    return best;
  };

  // ---------- Dynamic layer: probes, trails, rings and the decoy, rebuilt every frame ----------
  const CAP = 2400;
  const dyn = pointData(CAP);
  const dynMat = pointsMaterial();
  const dynPoints = points(dyn, dynMat, true);
  spin.add(dynPoints);
  let dn = 0;
  const push = (p: THREE.Vector3, c: THREE.Color, size: number, alpha: number, shape: 0 | 1) => {
    if (dn >= CAP) return;
    dyn.position.set([p.x, p.y, p.z], dn * 3);
    dyn.color.set([c.r, c.g, c.b], dn * 3);
    dyn.size[dn] = size;
    dyn.alpha[dn] = alpha;
    dyn.shape[dn] = shape;
    dn++;
  };

  // ---------- Simulation ----------
  let probeCount = 0;
  const makeProbe = (ai: boolean): Probe => {
    const d = randDir();
    return {
      ai,
      p: d.clone().multiplyScalar(rand(1.8, 3.6)),
      v: new THREE.Vector3(),
      mode: "in",
      aim: near(d, 0.6),
      speed: ai ? rand(0.7, 0.9) : rand(0.8, 1.15),
      swirl: rand(0.1, 0.35),
      axis: randDir(),
      out: 0,
      skim: 0,
      skimAxis: new THREE.Vector3(),
      trail: [],
      trailT: 0,
      life: 0,
      trap: ++probeCount % 5,
      lure: rand(0.12, 0.8),
      stair: rand(0.1, 0.6),
      cs: 0,
      cv: rand(0.55, 0.85),
      wait: 0,
      orb: rand(0.18, 0.6),
      orbAxis: randDir(),
      ang: rand(0, 6.28),
      dive: rand(1, 4),
      diving: 0,
    };
  };
  const probes = [
    ...Array.from({ length: 36 }, () => makeProbe(false)),
    ...Array.from({ length: 8 }, () => makeProbe(true)),
  ];
  const rings: Ring[] = [];
  const tmp = new THREE.Vector3();
  const tmp2 = new THREE.Vector3();
  const orbV = new THREE.Vector3();

  const hit = (t: Probe) => {
    const n = t.p.clone().normalize();
    for (let k = 0; k < OUTER; k++) if (normals[k].dot(n) > 0.975) heat[k] = Math.max(heat[k], 0.9);
    rings.push({ p: n.clone().multiplyScalar(1.02), t: 0, max: t.ai ? 34 : 26, c: RED });
    t.p.copy(n).multiplyScalar(1.04);
    if (t.ai) {
      // agents stay close and crawl along the surface, probing the next spot
      t.mode = "skim";
      t.skim = rand(1.0, 2.2);
      t.skimAxis.crossVectors(n, randDir()).normalize();
      t.v.copy(n).multiplyScalar(0.9);
    } else {
      // scanners and bots bounce away, then come back somewhere else
      t.mode = "out";
      t.out = rand(1.6, 2.4);
      t.v
        .copy(n)
        .multiplyScalar(t.speed * rand(0.7, 1))
        .add(tmp.crossVectors(n, randDir()).multiplyScalar(0.35));
    }
  };

  // ---------- Decoy and traps ----------
  // five traps on a ring around the globe (root space)
  const TRAPS = [0, 1, 2, 3, 4].map((i) => {
    const a = -Math.PI / 2 + (i * Math.PI * 2) / 5;
    return new THREE.Vector3(1.72 * Math.cos(a), -1.5 * Math.sin(a), 0.35 * Math.cos(a));
  });
  const DECOY = new THREE.Vector3(1.75, 0.05, 0);
  const trapLocal = TRAPS.map(() => new THREE.Vector3()); // spin space
  const trapWorld = TRAPS.map(() => new THREE.Vector3()); // world space
  let active = -1;

  // ---------- Scroll → stage progress ----------
  // Each stage runs from the middle of the previous chapter's hold to the middle of its own. Most of
  // the change happens at the hand-over, but a little is spread evenly so any scroll moves the film.
  let lureP = 0;
  let trapP = 0;
  let stairP = 0;
  let lureE = 0;
  let trapE = 0;
  let stairE = 0;
  let descentPx = 0;
  let centerP = 0;
  let centerE = 0;
  let copyMid = 1e5;
  const readScroll = () => {
    const y = window.scrollY;
    const vh = window.innerHeight;
    const mids = el.chapters.map((c) => {
      const [a, b] = holdRange(c);
      return (a + b) / 2;
    });
    const film = (a: number, b: number) => {
      const u = clamp01((y - a) / Math.max(1, b - a));
      const k = clamp01((u - 0.3) / 0.45);
      return 0.18 * u + 0.82 * k * k * (3 - 2 * k);
    };
    lureP = film(mids[0], mids[1]);
    trapP = film(mids[1], mids[2]);
    stairP = film(mids[2], mids[3]);
    descentPx = Math.max(0, vh - el.cloud.getBoundingClientRect().top);
    centerP = clamp01((descentPx - vh * 0.45) / (vh * 0.5));
    const cc = el.cloudCopy.getBoundingClientRect();
    copyMid = cc.top + cc.height / 2;
  };

  // ---------- Layout ----------
  const view = {
    w: 1,
    h: 1,
    colCx: 0,
    colL: 0,
    visH: 4.4,
    visW: 4.4,
    wpp: 0.005,
    desk: false,
    scale: 1,
  };
  const layout = () => {
    const w = host.clientWidth;
    const h = host.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    cam.aspect = w / h;
    cam.updateProjectionMatrix();
    const visH = 2 * Math.tan(THREE.MathUtils.degToRad(FOV / 2)) * CZ;
    const visW = visH * cam.aspect;
    const hr = host.getBoundingClientRect();
    const mr = el.column.getBoundingClientRect();
    const desk = mr.width > 0;
    const colW = desk ? mr.width : w;
    const colCx = desk ? mr.left + mr.width / 2 - hr.left : w / 2;
    const colL = desk ? el.texts.getBoundingClientRect().right - hr.left + 20 : -1e4;
    const scale = Math.min(1.35, (visH * 1.1) / 4.0, (visH * (colW / h) * 1.1) / 4.0);
    Object.assign(view, { w, h, colCx, colL, visH, visW, wpp: visH / h, desk, scale });
    cloudScale = Math.min(4.4, visW * 0.62);
    // dot size follows the panel height
    const dot = Math.max(scale, (scale * h) / 640);
    for (const m of [coreMat, dynMat, cliffMat, cloudMat]) m.uniforms.uScale.value = dot;
  };

  const place = () => {
    root.updateMatrixWorld(true);
    const k = easeInOutCubic(trapE);
    const g = easeInOutCubic(stairE);
    for (let i = 0; i < 5; i++) {
      trapWorld[i].copy(DECOY).lerp(TRAPS[i], k).lerp(GOAL, g);
      root.localToWorld(trapWorld[i]);
      spin.worldToLocal(trapLocal[i].copy(trapWorld[i]));
    }
  };

  let simT = 0;
  let nextCampaign = 3;
  let wasHot = false;
  const step = (dt: number) => {
    simT += dt;
    lureE = approach(lureE, lureP, 3, dt);
    trapE = approach(trapE, trapP, 2.5, dt);
    stairE = approach(stairE, stairP, 2.2, dt);
    centerE = approach(centerE, centerP, 4, dt);
    morph(stairE);
    coreMat.uniforms.uBreath.value = Math.max(0, 1 - stairE * 4);
    coreMat.uniforms.uFlat.value = dynMat.uniforms.uFlat.value = stairE;
    root.position.x = -0.8 * lureE * (1 - trapE);
    root.scale.setScalar(view.scale * (1 - 0.24 * trapE));
    root.position.y = descentPx * view.wpp;
    const rs = root.scale.x;
    const fallY = (-view.visH / 2 - root.position.y) / rs - 0.3;
    cliff.visible = stairE > 0.97;

    // the cloud follows the copy inside it
    const hostTop = host.getBoundingClientRect().top;
    let cy = copyMid - hostTop;
    if (!view.desk) {
      const below = window.innerHeight - (hostTop + view.h);
      cy =
        view.h * 0.5 + (copyMid - (hostTop + view.h + below * 0.5)) * (view.h / Math.max(1, below));
    }
    cloudA = stairE > 0.9 ? clamp01((view.h * 1.45 - cy) / (view.h * 0.45)) : 0;
    cloud.visible = cloudA > 0.01;
    cloudMat.uniforms.uFade.value = cloudA;
    const cx = lerp(view.colCx, view.w / 2, centerE);
    cloud.position.set(
      (view.w / 2 - cx) * view.wpp,
      -(cy - view.h / 2) * view.wpp - CL_MID * cloudScale,
      0,
    );
    cloud.scale.setScalar(cloudScale);
    // the rising cloud swallows the cliff line
    coreMat.uniforms.uClip.value = cliffMat.uniforms.uClip.value = cloudTop(
      root.position.x + xTop * rs,
    );
    // phones: the strip is too short for that, so the cliff just fades out as the cloud arrives
    coreMat.uniforms.uFade.value = cliffMat.uniforms.uFade.value = view.desk
      ? 1
      : 1 - Math.min(1, cloudA * 1.5);
    place();

    for (const t of probes) {
      const lured = lureE > t.lure;
      const climbing = t.mode === "climb" || t.mode === "fall";
      if (lured && stairE > t.stair) {
        if (!climbing) {
          t.mode = "climb";
          t.cs = rand(0, total(climb) * 0.5);
          t.wait = 0;
          t.trail.length = 0;
        }
        continue;
      }
      if (climbing || (lured && t.mode !== "decoy")) {
        t.mode = "decoy";
        t.v.set(0, 0, 0);
      } else if (!lured && t.mode === "decoy") {
        t.mode = "out";
        t.out = rand(1.6, 2.4);
        t.v.copy(t.p).sub(trapLocal[t.trap]).normalize().multiplyScalar(0.6);
      }
    }
    // now and then a coordinated wave aims at one region
    if ((nextCampaign -= dt) <= 0) {
      nextCampaign = rand(6, 9);
      const d = randDir();
      probes
        .filter((t) => !t.ai && t.mode === "out" && !(lureE > t.lure))
        .slice(0, 7)
        .forEach((t) => {
          t.mode = "in";
          t.aim = near(d, 0.2);
        });
    }

    for (const t of probes) {
      t.life += dt;
      if (t.mode === "in") {
        tmp.copy(t.aim).sub(t.p).normalize();
        tmp2.crossVectors(tmp, t.axis).normalize().multiplyScalar(t.swirl);
        tmp
          .add(tmp2)
          .normalize()
          .multiplyScalar(t.speed * (t.ai ? 1.25 : 1));
        t.p.addScaledVector(tmp, dt);
        if (t.p.length() < 1.03) hit(t);
      } else if (t.mode === "out") {
        t.p.addScaledVector(t.v, dt);
        t.v.multiplyScalar(1 - dt * 0.15);
        if (t.p.length() > t.out) {
          t.mode = "in";
          t.aim = randDir();
          t.axis = randDir();
        }
      } else if (t.mode === "decoy") {
        // swarm: orbit the decoy, now and then dive straight into it
        t.ang += dt * (t.ai ? 2.4 : 1.8);
        orbV
          .crossVectors(
            t.orbAxis,
            Math.abs(t.orbAxis.y) < 0.9 ? tmp2.set(0, 1, 0) : tmp2.set(1, 0, 0),
          )
          .normalize();
        orbV
          .applyAxisAngle(t.orbAxis, t.ang)
          .multiplyScalar(t.diving > 0 ? 0 : t.orb * (1 - 0.35 * trapE));
        const T = trapLocal[t.trap];
        tmp.copy(T).add(orbV).sub(t.p);
        const dist = tmp.length();
        const sp = Math.min(dist * 4, t.diving > 0 ? 2.2 : 1.6);
        if (dist > 1e-4) t.v.lerp(tmp.multiplyScalar(sp / dist), 1 - Math.exp(-dt * 5));
        t.p.addScaledVector(t.v, dt);
        if (t.diving > 0) {
          t.diving -= dt;
          if (t.p.distanceTo(T) < 0.07) {
            rings.push({ p: T.clone(), t: 0, max: 22, c: GREEN });
            t.diving = 0;
            t.dive = rand(1.2, 4);
            t.orbAxis = randDir();
          }
        } else if ((t.dive -= dt) <= 0) t.diving = 1.2;
      } else if (t.mode === "climb") {
        // march up the steps towards the green dot
        if (t.wait > 0) {
          t.wait -= dt;
          t.life = 0;
          continue;
        }
        t.cs += dt * t.cv;
        along(climb, t.cs, tmp);
        tmp.y += Math.abs(Math.sin(t.cs * 9 + t.trap)) * 0.05;
        t.p.lerp(tmp, 1 - Math.exp(-dt * 7));
        if (t.cs >= total(climb)) {
          t.mode = "fall";
          t.v.set(rand(0.35, 0.7), rand(0.1, 0.5), 0);
        }
      } else if (t.mode === "fall") {
        // off the last step, down the cliff, out of frame (or bouncing off the cloud)
        t.v.y -= 4.2 * dt;
        t.p.addScaledVector(t.v, dt);
        if (cloudA > 0.3 && t.v.y < 0) {
          const top = cloudTop(root.position.x + t.p.x * rs);
          const wy = root.position.y + t.p.y * rs;
          if (wy < top && wy > top - 0.35) {
            t.p.y = (top - root.position.y) / rs;
            t.v.y = Math.max(1.1, Math.abs(t.v.y) * 0.55) * rand(0.8, 1.15);
            t.v.x += rand(-0.7, 0.7);
          }
        }
        if (t.p.y < fallY) {
          t.mode = "climb";
          t.cs = 0;
          t.wait = rand(0, 2.2);
          t.trail.length = 0;
          along(climb, 0, t.p);
        }
      } else if (t.mode === "skim") {
        // lift off a little, then glide along the surface
        const r = t.p.length();
        const n = t.p.clone().normalize();
        n.applyAxisAngle(t.skimAxis, dt * 0.9);
        t.p.copy(n).multiplyScalar(r + (r < 1.16 ? 0.6 : 0) * dt);
        if ((t.skim -= dt) <= 0) {
          t.mode = "in";
          t.aim = near(n, 0.08);
        }
      }
      t.trailT += dt;
      if (t.trailT > 0.045) {
        t.trailT = 0;
        t.trail.unshift(t.p.clone());
        t.trail.length = Math.min(t.trail.length, t.ai ? 16 : 10);
      }
    }
    for (let i = rings.length - 1; i >= 0; i--) {
      rings[i].t += dt / 0.8;
      if (rings[i].t >= 1) rings.splice(i, 1);
    }
    // probed spots glow red and cool down
    let hot = false;
    for (let k = 0; k < OUTER; k++) {
      if (heat[k] <= 0) continue;
      heat[k] = Math.max(0, heat[k] - dt * 0.9);
      hot = true;
      const h = heat[k];
      core.color[k * 3] = lerp(PAPER.r, RED.r, h);
      core.color[k * 3 + 1] = lerp(PAPER.g, RED.g, h);
      core.color[k * 3 + 2] = lerp(PAPER.b, RED.b, h);
    }
    if (hot || wasHot) corePoints.geometry.attributes.aColor.needsUpdate = true;
    wasHot = hot;
  };

  const build = () => {
    dn = 0;
    for (const t of probes) {
      if (t.mode === "climb" && t.wait > 0) continue;
      const fade = Math.min(1, t.life * 1.2);
      const n = t.trail.length;
      t.trail.forEach((q, k) =>
        push(q, RED, (t.ai ? 3.6 : 3) * (1 - k / (n + 1)), 0.45 * (1 - k / n) * fade, 0),
      );
      push(t.p, RED, t.ai ? 6 : 4.4, fade, 0);
    }
    for (const g of rings) {
      const e = 1 - (1 - g.t) ** 3;
      push(g.p, g.c, 8 + g.max * e, (1 - g.t) * 0.8, 1);
    }
    // the decoy (one beacon), later the five traps
    if (lureE > 0.01) {
      const n = trapE > 0.02 && stairE < 0.98 ? 5 : 1;
      for (let i = 0; i < n; i++) {
        const P = trapLocal[i];
        const focus = active >= 0 && stairE < 0.5;
        const sz =
          lureE *
          (1 - 0.4 * trapE * (1 - stairE)) *
          (focus && active === i ? 1.6 : 1) *
          Math.min(1, host.clientHeight / 600);
        const dim = focus && active !== i ? 0.45 : 1;
        const pulse = 0.5 + 0.5 * Math.sin(simT * 5.5 + i * 1.3);
        push(P, GREEN, 110 * sz, 0.08 * lureE * dim, 0);
        for (const off of [0, 0.5]) {
          const k = (simT / 1.6 + off + i * 0.17) % 1;
          push(P, GREEN, (26 + 120 * k) * sz, (1 - k) * 0.6 * lureE * dim, 1);
        }
        push(P, GREEN, (26 + 8 * pulse) * sz, (0.8 + 0.2 * pulse) * lureE * dim, 0);
      }
    }
    // number tags beside the five traps
    const o = clamp01((trapE - 0.6) / 0.4) * Math.max(0, 1 - stairE * 3);
    el.labels.forEach((label, i) => {
      label.style.opacity = (o * (active >= 0 && active !== i ? 0.4 : 1)).toFixed(2);
      if (o > 0) {
        tmp.copy(trapWorld[i]).project(cam);
        const x = ((tmp.x + 1) / 2) * host.clientWidth + 16;
        const y = ((1 - tmp.y) / 2) * host.clientHeight - 22;
        label.style.transform = `translate(${x}px,${y}px)`;
      }
    });
    dynPoints.geometry.setDrawRange(0, dn);
    for (const a of Object.values(dynPoints.geometry.attributes)) a.needsUpdate = true;
  };

  const draw = () => {
    coreMat.uniforms.uTime.value = cloudMat.uniforms.uTime.value = simT;
    build();
    const cx = lerp(view.colCx, view.w / 2, centerE);
    cam.setViewOffset(view.w, view.h, view.w / 2 - cx, 0, view.w, view.h);
    // keep the animation out of the text column until the cloud takes the whole width
    const textsOn = view.desk && el.texts.getBoundingClientRect().bottom > 0;
    const left = textsOn ? (view.colL - cx) * view.wpp : -1e4;
    coreMat.uniforms.uLeft.value =
      dynMat.uniforms.uLeft.value =
      cliffMat.uniforms.uLeft.value =
        left;
    renderer.render(scene, cam);
  };

  // the globe turns slowly, follows the pointer a little, and also turns with the page,
  // so every bit of scroll visibly moves it; it settles flat as it becomes the staircase
  let spinY = 0;
  const pointer = { x: 0, y: 0 };
  const settle = () => {
    const f = 1 - easeInOutQuad(stairE);
    const turn = spinY + window.scrollY * 0.0009 + Math.PI;
    const wy = (((turn % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2)) - Math.PI;
    spin.rotation.set(0.35 * f, wy * f, 0.12 * f);
    return f;
  };

  // ---------- Wiring ----------
  const listeners = new AbortController();
  const { signal } = listeners;
  window.addEventListener("scroll", readScroll, { passive: true, signal });
  window.addEventListener("resize", readScroll, { signal });
  window.addEventListener(
    "pointermove",
    (e) => {
      pointer.x = (e.clientX / window.innerWidth) * 2 - 1;
      pointer.y = (e.clientY / window.innerHeight) * 2 - 1;
    },
    { passive: true, signal },
  );
  const resize = new ResizeObserver(() => {
    layout();
    readScroll();
    draw();
  });
  resize.observe(host);
  let onScreen = false;
  const io = new IntersectionObserver((es) => (onScreen = es[0].isIntersecting));
  io.observe(host);

  readScroll();
  settle();
  layout();
  for (let i = 0; i < 360; i++) step(1 / 60); // start mid-action
  draw();

  let raf = 0;
  let last = performance.now();
  const frame = (now: number) => {
    raf = requestAnimationFrame(frame);
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    if (!onScreen || document.hidden) return;
    step(dt);
    spinY += dt * 0.05;
    const f = settle();
    root.rotation.y += (pointer.x * 0.12 * f - root.rotation.y) * 0.03;
    root.rotation.x += (pointer.y * 0.08 * f - root.rotation.x) * 0.03;
    draw();
  };
  if (!prefersReducedMotion()) raf = requestAnimationFrame(frame);

  return {
    /** Highlights one trap (the open panel), or none with -1. */
    setActiveTrap(i: number) {
      active = i;
    },
    dispose() {
      cancelAnimationFrame(raf);
      listeners.abort();
      resize.disconnect();
      io.disconnect();
      disposeScene(scene);
      renderer.dispose();
      renderer.forceContextLoss();
      renderer.domElement.remove();
    },
  };
}
