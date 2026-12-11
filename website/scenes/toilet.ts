// The hero: a porcelain toilet in a white studio. Scroll progress through the hero track opens the lid,
// presses the flush, swings the camera overhead and dives it down the drain.
import * as THREE from "three";
import { clamp01, easeInOutQuad as ease, lerp, progress } from "@/lib/math";
import { prefersReducedMotion } from "@/lib/scroll";
import { createRenderer, disposeScene } from "./renderer";

const V = (x: number, y: number, z: number) => new THREE.Vector3(x, y, z);
const BZ = 0.04; // bowl centre z
const EL = 1.28; // bowl front-back elongation
// How fast the animation runs at the top of the hero track relative to an even pace; it ramps up
// to 2 − this by the bottom. With the 480vh track, the opening plays at the same pace as on an
// even 640vh track, and the dive down the drain takes about 40% less scrolling.
const SCROLL_EASE = 0.7;

// ---------- Geometry helpers ----------
const roundedRect = (w: number, h: number, r: number) => {
  const s = new THREE.Shape();
  const x = -w / 2;
  const y = -h / 2;
  s.moveTo(x + r, y);
  s.lineTo(x + w - r, y);
  s.quadraticCurveTo(x + w, y, x + w, y + r);
  s.lineTo(x + w, y + h - r);
  s.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
  s.lineTo(x + r, y + h);
  s.quadraticCurveTo(x, y + h, x, y + h - r);
  s.lineTo(x, y + r);
  s.quadraticCurveTo(x, y, x + r, y);
  return s;
};
const slab = (w: number, h: number, d: number, r: number, b: number) => {
  const g = new THREE.ExtrudeGeometry(roundedRect(w - 2 * b, h - 2 * b, r), {
    depth: d - 2 * b,
    bevelEnabled: true,
    bevelThickness: b,
    bevelSize: b,
    bevelSegments: 8,
    curveSegments: 20,
  });
  g.translate(0, 0, -(d - 2 * b) / 2);
  return g;
};
const mesh = (g: THREE.BufferGeometry, m: THREE.Material, p?: THREE.Vector3) => {
  const o = new THREE.Mesh(g, m);
  if (p) o.position.copy(p);
  o.castShadow = true;
  o.receiveShadow = true;
  return o;
};
const ellipse = (rx: number, ry: number) => {
  const s = new THREE.Shape();
  s.absellipse(0, 0, rx, ry, 0, Math.PI * 2, false, 0);
  return s;
};

/** How far the floor grid has faded to white at (x, z). */
const gridFade = (x: number, z: number) => clamp01((Math.hypot(x, z * 0.8) - 0.5) / 1.6);

type Options = {
  /** Tall element whose scroll range drives the animation. */
  track: HTMLElement;
  /** Called every frame with the smoothed 0..1 progress through the track. */
  onFrame: (p: number) => void;
};

export function mountToilet(host: HTMLElement, { track, onFrame }: Options) {
  const renderer = createRenderer(0xffffff);
  if (!renderer) return null;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 0.95;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.VSMShadowMap;
  host.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(30, 1, 0.002, 30);

  // ---------- Studio environment (soft boxes) for porcelain reflections ----------
  const pmrem = new THREE.PMREMGenerator(renderer);
  {
    const env = new THREE.Scene();
    env.add(
      new THREE.Mesh(
        new THREE.BoxGeometry(12, 7, 12),
        new THREE.MeshBasicMaterial({ color: 0x5d6066, side: THREE.BackSide }),
      ),
    );
    const softBox = (w: number, h: number, p: THREE.Vector3, i: number) => {
      const m = new THREE.Mesh(
        new THREE.PlaneGeometry(w, h),
        new THREE.MeshBasicMaterial({ color: new THREE.Color(i, i, i), side: THREE.DoubleSide }),
      );
      m.position.copy(p);
      m.lookAt(0, 0.5, 0);
      env.add(m);
    };
    softBox(5, 2, V(0, 3.4, 0), 6);
    softBox(1.6, 3.5, V(-5.5, 1.2, 1.5), 3.2);
    softBox(1.6, 3.5, V(5.5, 1.2, -1), 2.2);
    softBox(4, 2.2, V(0, 1.4, 5.8), 2.6);
    scene.environment = pmrem.fromScene(env, 0.035).texture;
    disposeScene(env);
  }

  // ---------- Lights (intensities in physical units: the original legacy values × π) ----------
  const key = new THREE.DirectionalLight(0xffffff, 1.3 * Math.PI);
  key.position.set(-1.8, 3.4, 1.6);
  key.castShadow = true;
  key.shadow.mapSize.set(2048, 2048);
  Object.assign(key.shadow.camera, {
    left: -0.8,
    right: 0.8,
    top: 1.2,
    bottom: -0.6,
    near: 0.5,
    far: 8,
  });
  key.shadow.radius = 14;
  key.shadow.bias = -0.0006;
  scene.add(key);
  scene.add(new THREE.HemisphereLight(0xffffff, 0xd9dadc, 0.35 * Math.PI));

  // ---------- Materials ----------
  const porcelain = new THREE.MeshPhysicalMaterial({
    color: 0xffffff,
    roughness: 0.2,
    metalness: 0,
    clearcoat: 0.9,
    clearcoatRoughness: 0.08,
    envMapIntensity: 0.9,
    side: THREE.DoubleSide,
  });
  const chrome = new THREE.MeshStandardMaterial({
    color: 0xffffff,
    metalness: 1,
    roughness: 0.12,
    envMapIntensity: 1.4,
  });

  const toilet = new THREE.Group();
  scene.add(toilet);

  // Bowl: one lathe surface, outside up over the rim and down the inside to the throat
  const inner: [number, number][] = [
    [0.034, 0.12],
    [0.035, 0.17],
    [0.039, 0.195],
    [0.052, 0.22],
    [0.075, 0.25],
    [0.1, 0.28],
    [0.124, 0.315],
  ];
  const profile: [number, number][] = [
    [0.125, 0],
    [0.131, 0.012],
    [0.123, 0.03],
    [0.109, 0.08],
    [0.104, 0.14],
    [0.118, 0.2],
    [0.145, 0.26],
    [0.168, 0.32],
    [0.18, 0.365],
    [0.184, 0.39],
    [0.179, 0.403],
    [0.168, 0.409],
    [0.157, 0.404],
    [0.151, 0.39],
    [0.141, 0.355],
    ...inner.toReversed(),
  ];
  const bowl = mesh(
    new THREE.LatheGeometry(
      profile.map(([x, y]) => new THREE.Vector2(x, y)),
      120,
    ),
    porcelain,
  );
  bowl.scale.set(1, 1, EL);
  bowl.position.z = BZ;
  toilet.add(bowl);
  const innerRadius = (y: number) => {
    for (let i = 1; i < inner.length; i++) {
      const [r0, y0] = inner[i - 1];
      const [r1, y1] = inner[i];
      if (y <= y1) return lerp(r0, r1, clamp01((y - y0) / (y1 - y0)));
    }
    return inner[inner.length - 1][0];
  };

  // Rear shroud, tank and cap
  toilet.add(mesh(slab(0.24, 0.34, 0.24, 0.06, 0.02), porcelain, V(0, 0.17, -0.31)));
  toilet.add(mesh(slab(0.46, 0.36, 0.17, 0.035, 0.016), porcelain, V(0, 0.58, -0.325)));
  toilet.add(mesh(slab(0.485, 0.036, 0.195, 0.03, 0.012), porcelain, V(0, 0.778, -0.325)));

  // Flush lever on the tank's front-left corner
  const escutcheon = mesh(
    new THREE.CylinderGeometry(0.022, 0.022, 0.008, 40),
    chrome,
    V(-0.19, 0.715, -0.237),
  );
  escutcheon.rotation.x = Math.PI / 2;
  toilet.add(escutcheon);
  const lever = new THREE.Group();
  lever.position.set(-0.19, 0.715, -0.231);
  lever.add(mesh(slab(0.085, 0.016, 0.012, 0.006, 0.004), chrome, V(-0.045, 0, 0)));
  toilet.add(lever);

  // Seat (elongated ring) and lid (hinged at the back)
  const seatShape = ellipse(0.182, 0.232);
  const hole = new THREE.Path();
  hole.absellipse(0, -0.012, 0.118, 0.152, 0, Math.PI * 2, true, 0);
  seatShape.holes.push(hole);
  const seatGeo = new THREE.ExtrudeGeometry(seatShape, {
    depth: 0.018,
    bevelEnabled: true,
    bevelThickness: 0.008,
    bevelSize: 0.008,
    bevelSegments: 6,
    curveSegments: 64,
  });
  seatGeo.rotateX(-Math.PI / 2);
  toilet.add(mesh(seatGeo, porcelain, V(0, 0.418, BZ)));

  const lidGeo = new THREE.ExtrudeGeometry(ellipse(0.186, 0.238), {
    depth: 0.014,
    bevelEnabled: true,
    bevelThickness: 0.009,
    bevelSize: 0.009,
    bevelSegments: 6,
    curveSegments: 64,
  });
  lidGeo.rotateX(-Math.PI / 2);
  lidGeo.translate(0, 0, 0.247);
  const lid = new THREE.Group();
  lid.position.set(0, 0.455, BZ - 0.247);
  lid.add(mesh(lidGeo, porcelain));
  toilet.add(lid);
  for (const x of [-0.08, 0.08]) {
    toilet.add(
      mesh(new THREE.CylinderGeometry(0.011, 0.011, 0.03, 24), chrome, V(x, 0.446, BZ - 0.238)),
    );
  }

  // ---------- Water: a swirl that speeds up and opens into a dark throat ----------
  const waterMat = new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    uniforms: { uT: { value: 0 }, uF: { value: 0 }, uD: { value: 0 }, uA: { value: 1 } },
    vertexShader: /* glsl */ `
      varying vec2 vUv;
      void main() { vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }`,
    fragmentShader: /* glsl */ `
      varying vec2 vUv;
      uniform float uT, uF, uD, uA;
      void main() {
        vec2 p = vUv * 2.0 - 1.0;
        float r = length(p);
        float a = atan(p.y, p.x);
        float sw = sin(a * 5.0 + log(r + 0.03) * 10.0 - uT);
        float band = smoothstep(0.35, 1.0, sw) * (0.06 + uF * 0.5) * smoothstep(0.05, 0.35, r);
        vec3 deep = vec3(0.70, 0.79, 0.82), edge = vec3(0.90, 0.95, 0.96);
        vec3 c = mix(deep, edge, smoothstep(0.0, 1.0, r)) + band * 0.22;
        float throat = smoothstep(uD * 0.6, uD + 0.18, r);
        c = mix(vec3(0.05, 0.06, 0.07), c, throat);
        float rim = 1.0 - smoothstep(0.97, 1.0, r);
        gl_FragColor = vec4(c, rim * mix(0.95, 0.8, throat) * uA);
      }`,
  });
  const water = new THREE.Mesh(new THREE.CircleGeometry(1, 128), waterMat);
  water.geometry.rotateX(-Math.PI / 2);
  water.renderOrder = 2;
  toilet.add(water);

  // ---------- Drain pipe: fades from porcelain white to black on the way down ----------
  const pipe = new THREE.Mesh(
    new THREE.CylinderGeometry(0.034, 0.034, 1.5, 48, 1, true),
    new THREE.ShaderMaterial({
      side: THREE.BackSide,
      vertexShader: /* glsl */ `
        varying float vY;
        void main() {
          vec4 w = modelMatrix * vec4(position, 1.0);
          vY = w.y;
          gl_Position = projectionMatrix * viewMatrix * w;
        }`,
      fragmentShader: /* glsl */ `
        varying float vY;
        void main() {
          float d = clamp((0.15 - vY) / 1.1, 0.0, 1.0);
          gl_FragColor = vec4(mix(vec3(0.93), vec3(0.04), smoothstep(0.0, 0.55, d)), 1.0);
        }`,
    }),
  );
  pipe.position.set(0, 0.12 - 0.75, BZ);
  const plug = new THREE.Mesh(
    new THREE.CircleGeometry(0.04, 32),
    new THREE.MeshBasicMaterial({ color: 0x0b0b0c, toneMapped: false, side: THREE.DoubleSide }),
  );
  plug.rotation.x = Math.PI / 2;
  plug.position.y = -0.74;
  pipe.add(plug);
  toilet.add(pipe);

  // ---------- Floor ----------
  // contact shadow: soft ambient occlusion under the base
  {
    const cv = document.createElement("canvas");
    cv.width = cv.height = 128;
    const g = cv.getContext("2d")!;
    const gr = g.createRadialGradient(64, 64, 0, 64, 64, 64);
    gr.addColorStop(0, "rgba(0,0,0,0.55)");
    gr.addColorStop(0.45, "rgba(0,0,0,0.28)");
    gr.addColorStop(1, "rgba(0,0,0,0)");
    g.fillStyle = gr;
    g.fillRect(0, 0, 128, 128);
    const ao = new THREE.Mesh(
      new THREE.PlaneGeometry(0.5, 0.78),
      new THREE.MeshBasicMaterial({
        map: new THREE.CanvasTexture(cv),
        transparent: true,
        depthWrite: false,
        toneMapped: false,
      }),
    );
    ao.rotation.x = -Math.PI / 2;
    ao.position.set(0, 0.001, -0.12);
    scene.add(ao);
  }
  // an invisible floor that hides everything below it, except a hole right where the drain pipe runs
  {
    const occluder = new THREE.Mesh(
      new THREE.RingGeometry(0.036, 60, 64, 1),
      new THREE.MeshBasicMaterial({ colorWrite: false, side: THREE.DoubleSide }),
    );
    occluder.rotation.x = -Math.PI / 2;
    occluder.position.set(0, -0.002, BZ);
    occluder.renderOrder = -1;
    scene.add(occluder);
  }
  const floor = new THREE.Mesh(
    new THREE.PlaneGeometry(6, 6),
    new THREE.ShadowMaterial({ opacity: 0.1 }),
  );
  floor.rotation.x = -Math.PI / 2;
  floor.receiveShadow = true;
  scene.add(floor);
  // hairline grid that fades out with distance
  {
    const pos: number[] = [];
    const col: number[] = [];
    const hair = new THREE.Color(0xd4d6d9);
    const white = new THREE.Color(0xffffff);
    const N = 96;
    const line = (x0: number, z0: number, x1: number, z1: number) => {
      for (let i = 0; i < N; i++) {
        const xa = lerp(x0, x1, i / N);
        const za = lerp(z0, z1, i / N);
        const xb = lerp(x0, x1, (i + 1) / N);
        const zb = lerp(z0, z1, (i + 1) / N);
        if (Math.hypot((xa + xb) / 2, (za + zb) / 2 - BZ) < 0.06) continue; // keep the drain hole clear
        pos.push(xa, 0.0005, za, xb, 0.0005, zb);
        const ca = hair.clone().lerp(white, gridFade(xa, za));
        const cb = hair.clone().lerp(white, gridFade(xb, zb));
        col.push(ca.r, ca.g, ca.b, cb.r, cb.g, cb.b);
      }
    };
    for (let v = -3; v <= 3 + 1e-6; v += 0.1) {
      line(v, -3, v, 3);
      line(-3, v, 3, v);
    }
    const g = new THREE.BufferGeometry();
    g.setAttribute("position", new THREE.Float32BufferAttribute(pos, 3));
    g.setAttribute("color", new THREE.Float32BufferAttribute(col, 3));
    scene.add(
      new THREE.LineSegments(
        g,
        new THREE.LineBasicMaterial({ vertexColors: true, toneMapped: false }),
      ),
    );
  }

  // ---------- Layout ----------
  let W = 1;
  let H = 1;
  const resize = new ResizeObserver(() => {
    W = host.clientWidth;
    H = host.clientHeight;
    renderer.setSize(W, H, false);
    camera.aspect = W / H;
    camera.updateProjectionMatrix();
  });
  resize.observe(host);

  // ---------- Scroll → timeline ----------
  let target = 0;
  let visible = true;
  const readScroll = () => {
    const r = track.getBoundingClientRect();
    const span = r.height - window.innerHeight;
    const u = span > 0 ? clamp01(-r.top / span) : 0;
    // the animation speeds up through the track (see SCROLL_EASE)
    target = SCROLL_EASE * u + (1 - SCROLL_EASE) * u * u;
    visible = r.bottom > 0;
  };
  const listeners = new AbortController();
  window.addEventListener("scroll", readScroll, { passive: true, signal: listeners.signal });
  window.addEventListener("resize", readScroll, { signal: listeners.signal });
  readScroll();

  const reduced = prefersReducedMotion();
  let P = target;
  let last = performance.now();
  let swirl = 0;
  let raf = 0;
  const target0 = new THREE.Vector3();

  const renderPose = (pose: number, dt: number) => {
    const seg = (a: number, b: number) => progress(pose, a, b);
    const narrow = W / H < 0.8;

    // phases overlap so the camera never stands still mid-scroll
    const lidT = ease(seg(0.02, 0.22));
    const press = ease(seg(0.16, 0.2)) - ease(seg(0.24, 0.29));
    const flushT = seg(0.19, 0.85);
    const birdT = ease(seg(0.17, 0.6));
    const diveT = seg(0.38, 0.97);

    lid.rotation.x = -THREE.MathUtils.degToRad(88) * lidT;
    lever.rotation.z = 0.55 * press;
    const wy = lerp(0.27, 0.232, ease(clamp01(flushT * 1.4)));
    const wr = innerRadius(wy) * 1.015;
    water.position.set(0, wy, BZ);
    water.scale.set(wr, 1, wr * EL);
    swirl += dt * (0.6 + flushT * 9);
    waterMat.uniforms.uT.value = swirl;
    waterMat.uniforms.uF.value = flushT;
    waterMat.uniforms.uD.value = lerp(0.05, 0.42, ease(flushT));
    pipe.visible = diveT > 0 || birdT > 0.9;

    // camera rig: target, elevation, azimuth, distance
    const front = narrow ? 3.8 : 2.7;
    const T = target0.set(0, 0.47, -0.04);
    const lt = ease(seg(0, 0.22));
    T.lerp(V(0, 0.45, 0), lt);
    let el = lerp(9, 26, lt);
    let d = lerp(front, front * 0.86, lt);
    let az = lerp(0, -18, lt);
    T.lerp(V(0, 0.27, BZ), birdT);
    el = lerp(el, 89.3, birdT);
    d = lerp(d, narrow ? 1.3 : 0.95, birdT);
    az = lerp(az, 0, birdT);
    const dv = diveT * diveT;
    T.y -= 1.25 * dv;
    d = lerp(d, 0.05, ease(diveT));
    az += 300 * dv;
    const er = THREE.MathUtils.degToRad(el);
    const ar = THREE.MathUtils.degToRad(az);
    camera.position.set(
      T.x + d * Math.cos(er) * Math.sin(ar),
      T.y + d * Math.sin(er),
      T.z + d * Math.cos(er) * Math.cos(ar),
    );
    camera.lookAt(T);
    waterMat.uniforms.uA.value = clamp01((camera.position.y - wy - 0.02) / 0.25);

    renderer.render(scene, camera);
  };

  if (reduced) {
    // Respect prefers-reduced-motion: render a single static studio frame without swirling or spinning.
    renderPose(0, 0);
    onFrame(target);
    const onStaticScroll = () => onFrame(target);
    const onStaticResize = () => renderPose(0, 0);
    window.addEventListener("scroll", onStaticScroll, { passive: true, signal: listeners.signal });
    window.addEventListener("resize", onStaticResize, { passive: true, signal: listeners.signal });
  } else {
    const frame = (now: number) => {
      raf = requestAnimationFrame(frame);
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      if (!visible || document.hidden) return;
      P += (target - P) * (1 - Math.exp(-dt * 7));
      renderPose(P, dt);
      onFrame(P);
    };
    raf = requestAnimationFrame(frame);
  }

  return {
    dispose() {
      cancelAnimationFrame(raf);
      listeners.abort();
      resize.disconnect();
      scene.environment?.dispose();
      pmrem.dispose();
      disposeScene(scene);
      renderer.dispose();
      renderer.forceContextLoss();
      renderer.domElement.remove();
    },
  };
}
