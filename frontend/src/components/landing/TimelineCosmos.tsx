// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
/* eslint-disable react-hooks/immutability -- per-frame mutation of a memoised three.js object is intentional */
"use client";

import { Canvas, useFrame } from "@react-three/fiber";
import { useEffect, useMemo, useRef, useState } from "react";
import { AdditiveBlending, Color, InstancedMesh, Object3D, Vector3 } from "three";

const SPHERES = 21;
const STARS = 156;
const BURST = 32;
const WAKE = 7;
const METEOR = 18;
const POINTS = STARS + SPHERES * (1 + WAKE) + BURST + METEOR;
const accents = { brass: "#e8a948", ember: "#ff8a5c", breach: "#ff5a6e" };
type Tone = keyof typeof accents;

// Repeatable placement keeps the composition stable across year changes.
function seed(index: number, channel: number) {
  const n = Math.sin(index * 127.1 + channel * 311.7) * 43758.5453;
  return n - Math.floor(n);
}

const sphereVertex = `
varying vec3 normalView;
varying vec3 eye;
void main() {
  vec4 pos = modelViewMatrix * instanceMatrix * vec4(position, 1.);
  normalView = normalize(normalMatrix * mat3(instanceMatrix) * normal);
  eye = -pos.xyz;
  gl_Position = projectionMatrix * pos;
}`;

const sphereFragment = `
uniform vec3 accent;
varying vec3 normalView;
varying vec3 eye;
void main() {
  vec3 n = normalize(normalView), v = normalize(eye);
  vec3 light = normalize(vec3(-.55, .72, .65));
  float facing = max(dot(n, v), 0.);
  float rim = pow(1. - facing, 2.6);
  float diffuse = max(dot(n, light), 0.);
  float highlight = max(dot(n, normalize(light + v)), 0.);
  vec3 color = accent * (.09 + .78 * diffuse + .36 * pow(facing, 7.) + 1.35 * rim);
  color += vec3(.66, .78, 1.) * (.22 * pow(highlight, 8.) + .85 * pow(highlight, 58.));
  gl_FragColor = vec4(color, 1.);
  #include <colorspace_fragment>
}`;

const pointVertex = `
attribute float diameter;
attribute float intensity;
attribute float softness;
uniform float pixels;
varying float alpha;
varying float blur;
void main() {
  vec4 p = modelViewMatrix * vec4(position, 1.);
  gl_Position = projectionMatrix * p;
  gl_PointSize = clamp(diameter * pixels / -p.z, 1., 120.);
  alpha = intensity;
  blur = softness;
}`;
const pointFragment = `
uniform vec3 accent;
varying float alpha;
varying float blur;
void main() {
  float r = length(gl_PointCoord * 2. - 1.);
  float mask = mix(1. - smoothstep(.22, 1., r), pow(max(1. - r, 0.), 2.5), blur);
  gl_FragColor = vec4(mix(accent, vec3(.85,.91,1.), .48 * (1. - blur)), alpha * mask);
  #include <colorspace_fragment>
}`;

function Field({ tone, reduced }: { tone: Tone; reduced: boolean }) {
  const mesh = useRef<InstancedMesh>(null);
  const field = useMemo(() => ({
    clock: 0, burstAge: 10, impulse: 0, previousTone: "", dummy: new Object3D(),
    centers: Array.from({ length: SPHERES }, () => new Vector3()),
    position: new Float32Array(POINTS * 3), diameter: new Float32Array(POINTS),
    intensity: new Float32Array(POINTS), softness: new Float32Array(POINTS),
    uniforms: { accent: { value: new Color(accents.brass) }, pixels: { value: 1 } },
    target: new Color(), parallaxX: 0, parallaxY: 0,
  }), []);
  const points = useRef<import("three").BufferGeometry>(null);
  useFrame(({ size, gl, pointer }, delta) => {
    if (!mesh.current || !points.current) return;
    const dt = Math.min(delta, .05);
    if (field.previousTone !== tone) {
      field.target.set(accents[tone]);
      if (field.previousTone && !reduced) {
        field.impulse = 1;
        field.burstAge = 0;
      } else field.uniforms.accent.value.copy(field.target);
      field.previousTone = tone;
    }
    field.impulse *= Math.exp(-dt * 2);
    field.clock += reduced ? 0 : dt * (1 + 2.5 * field.impulse);
    field.burstAge += dt;
    field.uniforms.accent.value.lerp(field.target, reduced ? 1 : 1 - Math.exp(-dt * 4));
    const t = field.clock;
    const halfHeight = Math.tan(Math.PI / 9) * 10;
    const halfWidth = halfHeight * size.width / Math.max(size.height, 1);
    field.uniforms.pixels.value = gl.getPixelRatio() * size.height / (2 * Math.tan(Math.PI / 9));
    field.parallaxX += ((pointer.x || 0) - field.parallaxX) * .035;
    field.parallaxY += ((pointer.y || 0) - field.parallaxY) * .035;
    let cursor = 0;
    function point(x: number, y: number, z: number, diameter: number, alpha: number, blur: number) {
      field.position[cursor * 3] = x;
      field.position[cursor * 3 + 1] = y;
      field.position[cursor * 3 + 2] = z;
      field.diameter[cursor] = diameter;
      field.intensity[cursor] = alpha;
      field.softness[cursor++] = blur;
    }
    for (let i = 0; i < STARS; i++) {
      const depth = seed(i, 1);
      const z = -4 + depth * 5;
      const plane = (10 - z) / 10;
      const x = ((seed(i, 2) + t * (.001 + depth * .005)) % 1) * 2 - 1;
      const y = ((seed(i, 3) + t * (.0007 + seed(i, 4) * .002)) % 1) * 2 - 1;
      point((x * halfWidth + field.parallaxX * depth * .12) * plane,
        (y * halfHeight + field.parallaxY * depth * .09) * plane, z,
        .025 + .067 * seed(i, 5), .48 + .30 * Math.sin(t * (.6 + depth) + i), 1 - depth);
    }
    // The larger bodies occupy the gutter between the columns and the outer edges.
    function orbit(i: number, time: number, out: Vector3) {
      const phase = seed(i, 7) * Math.PI * 2;
      const speed = .16 + seed(i, 8) * .32;
      const edge = i % 3;
      const x = edge === 0 ? -.17 : seed(i, 9) * 1.9 - .95;
      const y = edge === 0 ? seed(i, 10) * 1.5 - .75 : edge === 1 ? .81 : -.81;
      const z = -.7 + 1.45 * Math.sin(time * speed * .52 + phase);
      out.set((x + .09 * Math.sin(time * speed + phase)) * halfWidth,
        (y + .12 * Math.cos(time * speed * .81 + phase)) * halfHeight, z);
      return out;
    }
    for (let i = 0; i < SPHERES; i++) orbit(i, t, field.centers[i]);
    // Soft separation lets close passes resolve without a sudden change in direction.
    for (let i = 0; i < SPHERES; i++) {
      const a = field.centers[i];
      for (let j = i + 1; j < SPHERES; j++) {
        const b = field.centers[j];
        const diff = field.dummy.position.subVectors(a, b);
        const distance = diff.length();
        if (distance > 0 && distance < .52) {
          diff.multiplyScalar((.52 - distance) * .25 / distance);
          a.add(diff);
          b.sub(diff);
        }
      }
    }
    for (let i = 0; i < SPHERES; i++) {
      const center = field.centers[i];
      const radius = .06 + .24 * seed(i, 12) ** 1.5;
      field.dummy.position.copy(center);
      field.dummy.scale.setScalar(radius);
      field.dummy.updateMatrix();
      mesh.current.setMatrixAt(i, field.dummy.matrix);
      point(center.x, center.y, center.z, radius * 6, .36, 1);
      for (let k = 1; k <= WAKE; k++) {
        const tail = orbit(i, t - k * .105, field.dummy.position);
        point(tail.x, tail.y, tail.z - .04, radius * (1.8 - k / WAKE),
          seed(i, 8) > .55 ? .15 * (1 - k / (WAKE + 1)) : 0, 1);
      }
    }
    mesh.current.instanceMatrix.needsUpdate = true;
    const age = field.burstAge;
    for (let i = 0; i < BURST; i++) {
      const angle = seed(i, 14) * Math.PI * 2;
      const travel = (1 - Math.exp(-age * 2)) * (.7 + seed(i, 15) * 2);
      point(-halfWidth * .17 + travel * Math.cos(angle), travel * Math.sin(angle),
        seed(i, 16) * travel, .065, Math.max(0, 1 - age / 1.25), .4);
    }
    const cycle = Math.floor(t / 8);
    const flight = t % 8;
    for (let k = 0; k < METEOR; k++) {
      const u = flight - k * .014;
      point(halfWidth * (-.9 + .95 * u), halfHeight * (.55 + seed(cycle, 18) * .35 - .43 * u),
        .4, .095 - .003 * k, u > 0 && flight < 1.4 ? (1 - k / METEOR) * Math.sin(Math.PI * flight / 1.4) : 0, .6);
    }
    for (const attribute of Object.values(points.current.attributes)) attribute.needsUpdate = true;
  });
  return <>
    <instancedMesh ref={mesh} args={[undefined, undefined, SPHERES]} frustumCulled={false}>
      <sphereGeometry args={[1, 32, 24]} />
      <shaderMaterial uniforms={field.uniforms} vertexShader={sphereVertex} fragmentShader={sphereFragment} />
    </instancedMesh>
    <points frustumCulled={false}>
      <bufferGeometry ref={points}>
        <bufferAttribute attach="attributes-position" args={[field.position, 3]} />
        <bufferAttribute attach="attributes-diameter" args={[field.diameter, 1]} />
        <bufferAttribute attach="attributes-intensity" args={[field.intensity, 1]} />
        <bufferAttribute attach="attributes-softness" args={[field.softness, 1]} />
      </bufferGeometry>
      <shaderMaterial uniforms={field.uniforms} vertexShader={pointVertex} fragmentShader={pointFragment}
        transparent depthWrite={false} blending={AdditiveBlending} />
    </points>
  </>;
}

export default function TimelineCosmos({ tone, reduced }: { tone: Tone; reduced: boolean }) {
  const host = useRef<HTMLDivElement>(null);
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    if (!host.current) return;
    const observer = new IntersectionObserver(([entry]) => setVisible(entry.isIntersecting));
    observer.observe(host.current);
    return () => observer.disconnect();
  }, []);
  return <div ref={host} style={{ width: "100%", height: "100%" }}>
    <Canvas dpr={[1, 1.5]} camera={{ position: [0, 0, 10], fov: 40 }}
      frameloop={visible && !reduced ? "always" : "demand"} fallback={null}
      gl={{ alpha: true, antialias: true }} onCreated={({ gl }) => gl.setClearColor(0x000000, 0)}>
      <Field tone={tone} reduced={reduced} />
    </Canvas>
  </div>;
}
