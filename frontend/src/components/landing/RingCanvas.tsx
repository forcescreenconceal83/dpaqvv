"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Canvas, useFrame, useThree } from "@react-three/fiber";
import { Bloom, EffectComposer, Noise, Vignette } from "@react-three/postprocessing";
import { BlendFunction } from "postprocessing";
import {
  AdditiveBlending,
  BufferAttribute,
  BufferGeometry,
  CanvasTexture,
  SRGBColorSpace,
  Color,
  DoubleSide,
  FrontSide,
  PlaneGeometry,
  ShaderMaterial,
  type Group,
  type LineBasicMaterial,
  type LineSegments,
  type Mesh,
  type MeshBasicMaterial,
  type Points,
  type PointsMaterial,
} from "three";
import { buildCardTextures, CARD_H, CARD_W, CARDS, type CardKind } from "./cards";
import { ringState } from "./ringStore";

/* ------------------------------------------------------------------ utils */

const clamp01 = (v: number) => (v < 0 ? 0 : v > 1 ? 1 : v);
const expoOut = (t: number) => (t >= 1 ? 1 : 1 - Math.pow(2, -10 * t));
const easeInOut = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
const damp = (a: number, b: number, l: number, dt: number) => a + (b - a) * (1 - Math.exp(-l * dt));

const C = {
  brass: new Color("#e8a948"),
  breach: new Color("#ff5a6e"),
  lattice: new Color("#9db4ff"),
  seaglass: new Color("#7ee0c3"),
  mist: new Color("#5d6478"),
  signal: new Color("#46c8ff"),
};

/** Hero orbs: [x, y, z, scale]. They float around the centred copy, then merge into the core. */
const ORBS_WIDE: [number, number, number, number][] = [
  [-6.6, 2.2, -1.5, 0.82],
  [6.6, 2.4, -2.4, 0.7],
  [-6.1, -2.7, 0.2, 0.94],
  [6.3, -2.4, 0.3, 0.88],
  [-3.3, 4.0, -5, 0.24],
  [8.8, 0.4, -6, 0.22],
];
const ORBS_NARROW: [number, number, number, number][] = [
  [-2.0, 3.9, -1.5, 0.5],
  [2.1, 3.6, -2.5, 0.4],
  [-2.3, -4.0, 0, 0.55],
  [2.1, -3.8, 0, 0.5],
  [0.3, 4.6, -4.5, 0.16],
  [-0.5, -4.8, -3.5, 0.15],
];

const WHITE = new Color("#ffffff");
const N = CARDS.length;
const R = 4.9;
const LAST = 5;

type Target = { tint: Color; opacity: number; flip: number; push: number };

/** What a card should look like at an integer story stage. */
function targetFor(stage: number, kind: CardKind): Target {
  switch (stage) {
    case 0:
      return { tint: C.lattice, opacity: 0, flip: 0, push: 0 };
    case 1:
      return { tint: C.breach, opacity: 1, flip: 0, push: 0 };
    case 2:
      return { tint: C.breach, opacity: 0.12, flip: 0, push: 0 };
    case 3:
      return kind === "fp"
        ? { tint: C.mist, opacity: 0.28, flip: 0, push: 1.5 }
        : { tint: C.breach, opacity: 1, flip: 0, push: 0 };
    default: {
      const end = stage >= 5;
      if (kind === "fp") return { tint: C.mist, opacity: end ? 0.14 : 0.24, flip: 0, push: 1.7 };
      return { tint: kind === "tier1" ? C.seaglass : C.lattice, opacity: 1, flip: 1, push: 0 };
    }
  }
}

const CORE_TINT = [C.signal, C.breach, C.breach, C.lattice, C.seaglass, C.seaglass];

/** [x, y, scale, tilt] per stage. */
const WIDE: [number, number, number, number][] = [
  [3.1, 0, 0.92, 0.42],
  [0, 0, 0.76, 0.42],
  [0, 0.3, 0.6, 0.55],
  [-3.4, 0, 0.92, 0.3],
  [3.4, 0, 0.92, 0.26],
  [0, -0.6, 1.05, 0.2],
];
const NARROW: [number, number, number, number][] = [
  [0, 2.6, 0.48, 0.42],
  [0, 0, 0.42, 0.42],
  [0, 2.7, 0.42, 0.5],
  [0, 2.6, 0.5, 0.32],
  [0, 2.6, 0.5, 0.28],
  [0, 2.2, 0.56, 0.22],
];

function blendStage(stage: number) {
  const st = Math.min(Math.max(stage, 0), LAST);
  const i0 = Math.floor(st);
  const i1 = Math.min(i0 + 1, LAST);
  return { i0, i1, f: easeInOut(st - i0) };
}

/* ------------------------------------------------------------- geometry */

function buildLattice() {
  // Two Fibonacci shells + a sparse centre, bonded to nearest neighbours: a lattice orb.
  const shells: [number, number][] = [
    [1.45, 150],
    [0.95, 64],
    [0.45, 14],
  ];
  const pts: number[][] = [];
  const golden = Math.PI * (3 - Math.sqrt(5));
  for (const [r, n] of shells) {
    for (let i = 0; i < n; i++) {
      const y = 1 - (i / (n - 1)) * 2;
      const rr = Math.sqrt(1 - y * y);
      const th = golden * i;
      pts.push([Math.cos(th) * rr * r, y * r, Math.sin(th) * rr * r]);
    }
  }
  const pos = new Float32Array(pts.length * 3);
  pts.forEach((q, i) => pos.set(q, i * 3));
  const seg: number[] = [];
  const seen = new Set<string>();
  pts.forEach((a, i) => {
    const near = pts
      .map((b, j) => ({ j, d: Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]) }))
      .filter((x) => x.j !== i)
      .sort((x, y) => x.d - y.d)
      .slice(0, 3);
    for (const { j, d } of near) {
      if (d > 0.62) continue;
      const key = i < j ? `${i}-${j}` : `${j}-${i}`;
      if (seen.has(key)) continue;
      seen.add(key);
      seg.push(i, j);
    }
  });
  const points = new BufferGeometry();
  points.setAttribute("position", new BufferAttribute(pos, 3));
  const lines = new BufferGeometry();
  lines.setAttribute("position", new BufferAttribute(pos, 3));
  lines.setIndex(seg);
  return { points, lines };
}

function buildDust(count: number) {
  const pos = new Float32Array(count * 3);
  let s = 11;
  const rnd = () => ((s = (s * 16807) % 2147483647) / 2147483647);
  for (let i = 0; i < count; i++) {
    pos[i * 3] = (rnd() - 0.5) * 46;
    pos[i * 3 + 1] = (rnd() - 0.5) * 28;
    pos[i * 3 + 2] = -rnd() * 26 + 4;
  }
  const g = new BufferGeometry();
  g.setAttribute("position", new BufferAttribute(pos, 3));
  return g;
}

const PACKETS = 420;

const scanVertex = /* glsl */ `
  varying vec2 vUv;
  void main() { vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }
`;
const scanFragment = /* glsl */ `
  uniform vec3 uColor;
  uniform float uOpacity;
  varying vec2 vUv;
  void main() {
    float r = length(vUv - 0.5) * 2.0;           // 0 centre .. 1 rim
    float rim = smoothstep(0.90, 0.985, r) * (1.0 - smoothstep(0.985, 1.0, r));
    float sheet = smoothstep(0.35, 1.0, r) * 0.045;
    float a = clamp((rim * 0.9 + sheet) * uOpacity, 0.0, 1.0);
    gl_FragColor = vec4(min(uColor * (0.75 + rim * 0.45), vec3(1.0)), a);
  }
`;

/* ------------------------------------------------------------------ scene */

function Ring({ onReady }: { onReady: () => void }) {
  const [textures, setTextures] = useState<{ front: CanvasTexture; back: CanvasTexture }[] | null>(null);
  const group = useRef<Group>(null);
  const cardRefs = useRef<(Group | null)[]>([]);
  const frontMats = useRef<(MeshBasicMaterial | null)[]>([]);
  const backMats = useRef<(MeshBasicMaterial | null)[]>([]);
  const core = useRef<Group>(null);
  const corePts = useRef<Points>(null);
  const coreLines = useRef<LineSegments>(null);
  const scan = useRef<Mesh>(null);
  const packets = useRef<Points>(null);
  const dust = useRef<Points>(null);
  const orbRefs = useRef<(Group | null)[]>([]);
  const orbPts = useRef<(PointsMaterial | null)[]>([]);
  const orbLines = useRef<(LineBasicMaterial | null)[]>([]);
  const size = useThree((s) => s.size);
  const readySent = useRef(false);

  // Card faces need the web fonts, so draw them once fonts are ready.
  useEffect(() => {
    let alive = true;
    const fam = (v: string) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
    Promise.all([
      document.fonts.load(`800 104px ${fam("--font-dots") || "sans-serif"}`),
      document.fonts.load(`500 30px ${fam("--font-text") || "sans-serif"}`),
      document.fonts.load(`500 26px ${fam("--font-plex-mono") || "monospace"}`),
    ])
      .catch(() => undefined)
      .then(() => document.fonts.ready)
      .then(() => {
        if (alive) setTextures(buildCardTextures());
      });
    return () => {
      alive = false;
    };
  }, []);
  useEffect(() => () => textures?.forEach((t) => (t.front.dispose(), t.back.dispose())), [textures]);

  const { lattice, dustGeo, packetGeo, scanGeo, scanMat, cardGeo, seeds } = useMemo(() => {
    const scanGeo = new PlaneGeometry((R + 1.0) * 2, (R + 1.0) * 2, 1, 1);
    scanGeo.rotateX(-Math.PI / 2);
    const scanMat = new ShaderMaterial({
      vertexShader: scanVertex,
      fragmentShader: scanFragment,
      uniforms: { uColor: { value: new Color(0.55, 0.66, 1.0) }, uOpacity: { value: 0 } },
      transparent: true,
      depthWrite: false,
      blending: AdditiveBlending,
      side: DoubleSide,
      toneMapped: false,
    });
    const packetGeo = new BufferGeometry();
    packetGeo.setAttribute("position", new BufferAttribute(new Float32Array(PACKETS * 3), 3));
    const seeds = Array.from({ length: PACKETS }, (_, i) => ({
      card: i % N,
      u: (i * 0.6180339) % 1,
      spread: ((i * 7919) % 100) / 100 - 0.5,
    }));
    return {
      lattice: buildLattice(),
      dustGeo: buildDust(1400),
      packetGeo,
      scanGeo,
      scanMat,
      cardGeo: new PlaneGeometry(CARD_W, CARD_H),
      seeds,
    };
  }, []);

  const cardState = useRef(CARDS.map(() => ({ tint: C.brass.clone(), opacity: 0, flip: 0, push: 0 })));
  const view = useRef({ stage: 0, spin: 0, x: 0, y: 0, s: 1, tilt: 0.3, scan: 0, harvest: 0, core: C.lattice.clone() });

  useFrame((frame, delta) => {
    if (!textures) return;
    const dt = Math.min(delta, 0.05);
    const t = frame.clock.elapsedTime;
    const v = view.current;
    const state = cardState.current;
    v.stage = damp(v.stage, ringState.stage, 3, dt);
    const { i0, i1, f } = blendStage(v.stage);

    // Intro fly-in (the single load moment)
    const intro = ringState.introStart ? (performance.now() - ringState.introStart) / 1000 : 0;

    // Weights for chapter-specific effects
    const near = (k: number) => clamp01(1 - Math.abs(v.stage - k));
    v.scan = damp(v.scan, near(3), 4, dt);
    v.harvest = damp(v.harvest, near(1), 4, dt);
    v.spin += dt * (0.11 + v.scan * 0.12);

    // Framing
    const narrow = size.width / Math.max(size.height, 1) < 0.95;
    const frames = narrow ? NARROW : WIDE;
    const a = frames[i0];
    const b = frames[i1];
    const g = group.current;
    if (g) {
      g.position.set(a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f, 0);
      const introScale = 0.86 + 0.14 * expoOut(clamp01(intro / 2.2));
      g.scale.setScalar((a[2] + (b[2] - a[2]) * f) * introScale);
      const tilt = a[3] + (b[3] - a[3]) * f;
      g.rotation.x = damp(g.rotation.x, tilt + ringState.py * 0.07, 3, dt);
      g.rotation.z = damp(g.rotation.z, -0.06 + ringState.px * 0.03, 3, dt);
      g.rotation.y = damp(g.rotation.y, ringState.px * 0.12, 3, dt);
    }

    // Cards
    for (let i = 0; i < N; i++) {
      const card = cardRefs.current[i];
      const fm = frontMats.current[i];
      const bm = backMats.current[i];
      if (!card || !fm || !bm) continue;
      const kind = CARDS[i].kind;
      const A = targetFor(i0, kind);
      const B = targetFor(i1, kind);
      // Stagger flips around the ring so they ripple rather than snap.
      const local = clamp01((f - (i / N) * 0.35) / 0.65);
      const st = state[i];
      const tc = A.tint.clone().lerp(B.tint, local);
      st.tint.lerp(tc, 1 - Math.exp(-5 * dt));
      st.flip = damp(st.flip, A.flip + (B.flip - A.flip) * local, 5, dt);
      st.push = damp(st.push, A.push + (B.push - A.push) * local, 4, dt);

      const kt = ringState.introStart ? expoOut(clamp01((intro - 0.15 - i * 0.06) / 1.4)) : 0;
      const k = Math.min(kt, easeInOut(clamp01((v.stage - 0.15 - (i / N) * 0.3) / 0.7)));
      st.opacity = damp(st.opacity, (A.opacity + (B.opacity - A.opacity) * local) * k, 6, dt);

      const theta = (i / N) * Math.PI * 2 + v.spin;
      const rad = (R + st.push) * (0.35 + 0.65 * k) + (1 - k) * 6;
      card.position.set(Math.sin(theta) * rad, Math.sin(t * 0.8 + i) * 0.08 + (1 - k) * 2.5, Math.cos(theta) * rad);
      // Face mostly outward toward the viewer; flip reveals the back face.
      card.rotation.y = Math.sin(theta) * 0.35 + st.flip * Math.PI;
      card.rotation.z = (1 - k) * (i % 2 ? 0.6 : -0.6);

      // Lift the tint toward white so type stays crisp on the glass.
      fm.color.copy(st.tint).lerp(WHITE, 0.4);
      bm.color.copy(fm.color);
      // Cards on the far side of the ring fade a little for depth.
      const depth = 0.68 + 0.32 * ((Math.cos(theta) + 1) / 2);
      fm.opacity = st.opacity * depth;
      bm.opacity = st.opacity * depth;
    }

    // Lattice core
    const coreTarget = CORE_TINT[i0].clone().lerp(CORE_TINT[i1], f);
    v.core.lerp(coreTarget, 1 - Math.exp(-3 * dt));
    if (core.current) {
      const ck = expoOut(clamp01((intro - 0.05) / 1.8)) * easeInOut(clamp01((v.stage - 0.3) / 0.6));
      core.current.scale.setScalar(ck * (1.05 + Math.sin(t * 1.4) * 0.02 + v.harvest * 0.08));
      core.current.visible = core.current.scale.x > 0.02;
      core.current.rotation.y = t * 0.12;
      core.current.rotation.x = Math.sin(t * 0.21) * 0.25;
    }
    if (corePts.current) (corePts.current.material as PointsMaterial).color.copy(v.core);
    if (coreLines.current) {
      const lm = coreLines.current.material as MeshBasicMaterial;
      lm.color.copy(v.core);
      lm.opacity = 0.32 + v.scan * 0.18;
    }

    // Scan beam (stage 3)
    if (scan.current) {
      scan.current.position.y = Math.sin(t * 1.7) * 1.15;
      (scan.current.material as ShaderMaterial).uniforms.uOpacity.value = v.scan * 0.75;
      scan.current.visible = v.scan > 0.01;
    }

    // Harvest packets (stage 1): data streaming off every card into the dark
    const pk = packets.current;
    if (pk) {
      pk.visible = v.harvest > 0.01;
      (pk.material as PointsMaterial).opacity = v.harvest * 0.9;
      if (pk.visible) {
        const P = pk.geometry.getAttribute("position") as BufferAttribute;
        const arr = P.array as Float32Array;
        for (let j = 0; j < PACKETS; j++) {
          const s = seeds[j];
          const u = (s.u + t * 0.22) % 1;
          const theta = (s.card / N) * Math.PI * 2 + v.spin;
          const r0 = R + state[s.card].push;
          const r = r0 + u * 5.5;
          arr[j * 3] = Math.sin(theta + s.spread * 0.08) * r;
          arr[j * 3 + 1] = s.spread * 0.9 + u * u * 1.6;
          arr[j * 3 + 2] = Math.cos(theta + s.spread * 0.08) * r;
        }
        P.needsUpdate = true;
      }
    }

    // Hero orbs: float around the copy, then fly into the core as chapter 1 arrives.
    const hero = 1 - easeInOut(clamp01(v.stage / 0.85));
    const orbLayout = narrow ? ORBS_NARROW : ORBS_WIDE;
    for (let i = 0; i < orbLayout.length; i++) {
      const o = orbRefs.current[i];
      if (!o) continue;
      const [ox, oy, oz, os] = orbLayout[i];
      const appear = ringState.introStart ? expoOut(clamp01((intro - 0.1 - i * 0.12) / 1.6)) : 0;
      const m = 1 - hero; // 0 in hero, 1 merged
      o.position.set(
        (ox + ringState.px * (0.25 + i * 0.05)) * hero,
        (oy + Math.sin(t * 0.5 + i * 1.7) * 0.18 - ringState.py * 0.12) * hero,
        oz * (1 - m),
      );
      o.scale.setScalar(os * (0.6 + 0.4 * appear) * (1 - m * 0.75));
      o.rotation.y = t * (0.08 + i * 0.015) + i;
      o.rotation.x = Math.sin(t * 0.2 + i) * 0.3;
      o.visible = hero * appear > 0.01;
      const pm = orbPts.current[i];
      const lm = orbLines.current[i];
      if (pm) pm.opacity = hero * appear;
      if (lm) lm.opacity = hero * appear * 0.34;
    }

    if (dust.current) {
      dust.current.rotation.y = t * 0.01 + ringState.px * 0.04;
      dust.current.position.y = Math.sin(t * 0.1) * 0.3;
    }

    if (!readySent.current) {
      readySent.current = true;
      onReady();
    }
  });

  return (
    <>
      <points ref={dust} geometry={dustGeo}>
        <pointsMaterial size={0.045} color="#7fb8ff" transparent opacity={0.4} depthWrite={false} sizeAttenuation toneMapped={false} />
      </points>

      {ORBS_WIDE.map((_, i) => (
        <group key={`orb-${i}`} ref={(el) => void (orbRefs.current[i] = el)} visible={false}>
          <points geometry={lattice.points}>
            <pointsMaterial
              ref={(m) => void (orbPts.current[i] = m)}
              color="#46c8ff"
              size={0.09}
              transparent
              opacity={0}
              depthWrite={false}
              blending={AdditiveBlending}
              sizeAttenuation
              toneMapped={false}
            />
          </points>
          <lineSegments geometry={lattice.lines}>
            <lineBasicMaterial
              ref={(m) => void (orbLines.current[i] = m)}
              color="#2f9bd6"
              transparent
              opacity={0}
              depthWrite={false}
              blending={AdditiveBlending}
              toneMapped={false}
            />
          </lineSegments>
        </group>
      ))}

      <group ref={group}>
        <group ref={core}>
          <points ref={corePts} geometry={lattice.points}>
            <pointsMaterial size={0.085} transparent opacity={1} depthWrite={false} blending={AdditiveBlending} sizeAttenuation toneMapped={false} />
          </points>
          <lineSegments ref={coreLines} geometry={lattice.lines}>
            <lineBasicMaterial transparent opacity={0.16} depthWrite={false} blending={AdditiveBlending} toneMapped={false} />
          </lineSegments>
        </group>

        <mesh ref={scan} geometry={scanGeo} material={scanMat} visible={false} />

        <points ref={packets} geometry={packetGeo} visible={false}>
          <pointsMaterial size={0.06} color="#ff5a6e" transparent opacity={0} depthWrite={false} blending={AdditiveBlending} sizeAttenuation toneMapped={false} />
        </points>

        {textures &&
          CARDS.map((c, i) => (
            <group key={`${c.file}-${i}`} ref={(el) => void (cardRefs.current[i] = el)}>
              <mesh geometry={cardGeo}>
                <meshBasicMaterial
                  ref={(m) => void (frontMats.current[i] = m)}
                  map={textures[i].front}
                  transparent
                  opacity={0}
                  depthWrite={false}
                  side={FrontSide}
                  toneMapped={false}
                />
              </mesh>
              <mesh geometry={cardGeo} rotation={[0, Math.PI, 0]}>
                <meshBasicMaterial
                  ref={(m) => void (backMats.current[i] = m)}
                  map={textures[i].back}
                  transparent
                  opacity={0}
                  depthWrite={false}
                  side={FrontSide}
                  toneMapped={false}
                />
              </mesh>
            </group>
          ))}
      </group>
    </>
  );
}

/** Deep blue-black radial glow behind everything. */
function Backdrop() {
  const tex = useMemo(() => {
    const c = document.createElement("canvas");
    c.width = 1024;
    c.height = 640;
    const ctx = c.getContext("2d")!;
    const g = ctx.createRadialGradient(512, 250, 20, 512, 300, 720);
    g.addColorStop(0, "#0e2140");
    g.addColorStop(0.35, "#0a1428");
    g.addColorStop(1, "#05070d");
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, 1024, 640);
    const t = new CanvasTexture(c);
    t.colorSpace = SRGBColorSpace;
    return t;
  }, []);
  useEffect(() => () => tex.dispose(), [tex]);
  return <primitive object={tex} attach="background" />;
}

/** Stops the render loop while Next's <Activity> keeps this route hidden. */
function LoopGuard() {
  const setFrameloop = useThree((s) => s.setFrameloop);
  useEffect(() => {
    setFrameloop("always");
    return () => setFrameloop("never");
  }, [setFrameloop]);
  return null;
}

export default function RingCanvas({ onReady }: { onReady: () => void }) {
  return (
    <Canvas
      dpr={[1, 1.5]}
      camera={{ position: [0, 0.6, 13], fov: 38, near: 0.1, far: 80 }}
      gl={{ antialias: true, powerPreference: "high-performance", alpha: false, stencil: false }}
      aria-hidden
    >
      <Backdrop />
      <fog attach="fog" args={["#05070d", 18, 38]} />
      <LoopGuard />
      <Ring onReady={onReady} />
      <EffectComposer multisampling={0}>
        <Bloom mipmapBlur intensity={0.9} luminanceThreshold={0.22} luminanceSmoothing={0.3} radius={0.7} />
        <Noise premultiply blendFunction={BlendFunction.SOFT_LIGHT} opacity={0.35} />
        <Vignette eskil={false} offset={0.25} darkness={0.75} />
      </EffectComposer>
    </Canvas>
  );
}
