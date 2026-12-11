import * as THREE from "three";

// The scenes were tuned with colours used as given (three.js before r152), so keep it that way.
THREE.ColorManagement.enabled = false;

/** A WebGL renderer with a canvas that fills its parent, or null where WebGL is unavailable. */
export function createRenderer(clearColor: number) {
  // ask for the context first: three.js logs an error when it can't get one, a plain check doesn't
  const canvas = document.createElement("canvas");
  const context = canvas.getContext("webgl2", {
    alpha: false,
    antialias: true,
    depth: true,
    stencil: false,
    premultipliedAlpha: true,
    preserveDrawingBuffer: false,
  });
  if (!context) return null;
  const renderer = new THREE.WebGLRenderer({ canvas, context });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.setClearColor(clearColor, 1);
  renderer.domElement.style.cssText = "display:block;width:100%;height:100%";
  return renderer;
}

/** Frees the GPU resources of everything in a scene. */
export function disposeScene(scene: THREE.Object3D) {
  scene.traverse((o) => {
    if (!(
      o instanceof THREE.Mesh ||
      o instanceof THREE.Points ||
      o instanceof THREE.LineSegments
    )) {
      return;
    }
    o.geometry.dispose();
    for (const m of [o.material].flat() as THREE.Material[]) {
      for (const v of Object.values(m)) if (v instanceof THREE.Texture) v.dispose();
      m.dispose();
    }
  });
}
