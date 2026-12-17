"use client";

import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import Link from "next/link";
import dynamic from "next/dynamic";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useGSAP } from "@gsap/react";
import Lenis from "lenis";
import { ArrowDown, ArrowUpRight } from "lucide-react";
import { LogoMark } from "@/components/app/AppHeader";
import { Launcher } from "./Launcher";
import { Countdown } from "./Countdown";
import { Loader } from "./Loader";
import { StaticCards } from "./StaticCards";
import { HeroSwap } from "./HeroSwap";
import { ringState } from "./ringStore";
import "./landing.css";

gsap.registerPlugin(useGSAP, ScrollTrigger);

const TimelineCosmos = dynamic(() => import("./TimelineCosmos"), { ssr: false });
const RingCanvas = dynamic(() => import("./RingCanvas"), { ssr: false });

/* ------------------------------------------------------------ environment */

type Mode = "pending" | "reduced" | "nowebgl" | "3d";

let webglCache: boolean | null = null;
function hasWebGL() {
  if (webglCache !== null) return webglCache;
  try {
    const c = document.createElement("canvas");
    webglCache = !!(c.getContext("webgl2") ?? c.getContext("webgl"));
  } catch {
    webglCache = false;
  }
  return webglCache;
}
const RM = "(prefers-reduced-motion: reduce)";
const subscribeMode = (cb: () => void) => {
  const mq = window.matchMedia(RM);
  mq.addEventListener("change", cb);
  return () => mq.removeEventListener("change", cb);
};
const getMode = (): Mode => (window.matchMedia(RM).matches ? "reduced" : hasWebGL() ? "3d" : "nowebgl");
const getServerMode = (): Mode => "pending";

/* ---------------------------------------------------------------- content */

const YEARS = [
  { year: "2027", tone: "brass", text: "NSA CNSA 2.0 begins requiring quantum-resistant algorithms in new national security systems." },
  { year: "2030", tone: "ember", text: "NIST IR 8547 deprecates RSA and elliptic-curve cryptography." },
  { year: "2035", tone: "breach", text: "NIST IR 8547 sets the deadline for phasing out RSA and elliptic-curve cryptography." },
] as const;

const STEPS = [
  { name: "Recon", text: "Shallow-clones the repo and maps every language, manifest and config where crypto can hide." },
  { name: "Scan", text: "A deterministic sweep flags RSA, ECDSA, ECDH, MD5, SHA-1, 3DES and TLS 1.2 in under two seconds." },
  { name: "Analyse", text: "The agent opens each file with tools, traces what the crypto protects, and dismisses false positives with evidence." },
  { name: "Plan", text: "Risk = Vulnerability × Urgency × Exposure, sequenced into three migration waves." },
];

const MIGRATIONS = [
  { from: "MD5 · SHA-1", to: "SHA-256", tier: 1 },
  { from: "DES · 3DES", to: "AES-256-GCM", tier: 1 },
  { from: "TLS ≤ 1.2", to: "TLS 1.3", tier: 1 },
  { from: "RSA · ECDSA", to: "ML-DSA-65", tier: 2 },
  { from: "ECDH · DH", to: "ML-KEM-768", tier: 2 },
] as const;

/* ------------------------------------------------------------- component */

export function Landing() {
  const root = useRef<HTMLDivElement>(null);
  const lenisRef = useRef<Lenis | null>(null);
  const navRef = useRef<HTMLElement>(null);
  const revealed = useRef(false);
  const mode = useSyncExternalStore(subscribeMode, getMode, getServerMode);
  const [sceneReady, setSceneReady] = useState(false);
  const [introDone, setIntroDone] = useState(false);
  const [milestone, setMilestone] = useState(0);
  const deadline = useRef<HTMLElement>(null);
  const currentYear = YEARS[milestone];

  useGSAP(() => {
    if (mode !== "3d" || !deadline.current) return;
    const update = (trigger: ScrollTrigger) =>
      setMilestone(Math.min(YEARS.length - 1, Math.floor(trigger.progress * YEARS.length)));
    ScrollTrigger.create({
      trigger: deadline.current,
      start: "top top",
      end: "bottom bottom",
      onRefresh: update,
      onUpdate: update,
    });
  }, { dependencies: [mode], revertOnUpdate: true });

  function selectMilestone(index: number) {
    const section = deadline.current;
    if (mode === "3d" && section) {
      const travel = section.offsetHeight - (section.firstElementChild?.clientHeight ?? window.innerHeight);
      const top = window.scrollY + section.getBoundingClientRect().top + travel * (index + 0.5) / YEARS.length;
      if (lenisRef.current) lenisRef.current.scrollTo(top, { immediate: true });
      else window.scrollTo(0, top);
    }
    setMilestone(index);
  }

  const onSceneReady = useCallback(() => setSceneReady(true), []);
  const onLoaderDone = useCallback(() => {
    ringState.introStart = performance.now();
    setIntroDone(true);
  }, []);

  const motion = mode === "3d" || mode === "nowebgl";

  // The single load moment: hero copy rises line by line as the ring flies in.
  useGSAP(
    () => {
      if (!introDone || !motion || revealed.current) return;
      revealed.current = true;
      const tl = gsap.timeline({ defaults: { ease: "expo.out" } });
      tl.from(".lp-hero__line > span", { yPercent: 110, duration: 1.4, stagger: 0.09 }, 0.1)
        .from("[data-reveal]", { y: 24, autoAlpha: 0, duration: 1.1, stagger: 0.07, clearProps: "all" }, 0.45)
        .from(".lp-nav", { y: -16, autoAlpha: 0, duration: 1, clearProps: "all" }, 0.3);
    },
    { scope: root, dependencies: [introDone, motion] },
  );

  // Smooth scroll + the ring's story stage + scrubbed lists.
  useGSAP(
    () => {
      if (!motion || !root.current) return;
      const lenis = new Lenis({ lerp: 0.09, wheelMultiplier: 0.9, anchors: true });
      lenisRef.current = lenis;
      lenis.on("scroll", ScrollTrigger.update);
      const tick = (time: number) => lenis.raf(time * 1000);
      gsap.ticker.add(tick);
      gsap.ticker.lagSmoothing(0);

      const chapters = gsap.utils.toArray<HTMLElement>("[data-chapter]", root.current);
      const parts = chapters.slice(1).map(() => 0);
      const publish = () => {
        ringState.stage = parts.reduce((a, b) => a + b, 0);
      };
      const lastIdx = chapters.length - 2;
      chapters.slice(1).forEach((el, i) => {
        const isLast = i === lastIdx;
        ScrollTrigger.create({
          trigger: el,
          start: isLast ? "top 95%" : "top 75%",
          end: isLast ? "top 30%" : "top 15%",
          onUpdate: (s) => ((parts[i] = s.progress), publish()),
          onRefresh: (s) => ((parts[i] = s.progress), publish()),
        });
      });

      const mm = gsap.matchMedia();
      mm.add("(min-width: 900px)", () => {
        const steppers = gsap.utils.toArray<HTMLElement>("[data-stepper]", root.current);
        steppers.forEach((stepper) => {
          const items = Array.from(stepper.querySelectorAll<HTMLElement>("[data-step]"));
          const section = stepper.closest("section");
          if (!section || !items.length) return;
          stepper.classList.add("lp-scrub");
          const setActive = (p: number) => {
            const idx = Math.min(items.length - 1, Math.floor(p * items.length * 0.999));
            items.forEach((it, k) => it.toggleAttribute("data-active", k <= idx));
            items.forEach((it, k) => it.toggleAttribute("data-current", k === idx));
          };
          ScrollTrigger.create({
            trigger: section,
            start: "top 20%",
            end: "bottom 80%",
            onUpdate: (s) => setActive(s.progress),
            onRefresh: (s) => setActive(s.progress),
          });
        });
        return () => steppers.forEach((s) => s.classList.remove("lp-scrub"));
      });

      return () => {
        gsap.ticker.remove(tick);
        lenis.destroy();
        lenisRef.current = null;
      };
    },
    { scope: root, dependencies: [motion] },
  );

  // Nav: near-clear over the hero, solid frosted glass once the page scrolls.
  useEffect(() => {
    let raf = 0;
    const update = () => {
      raf = 0;
      navRef.current?.toggleAttribute("data-scrolled", window.scrollY > 40);
    };
    const onScroll = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };
    update();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      window.removeEventListener("scroll", onScroll);
      if (raf) cancelAnimationFrame(raf);
    };
  }, []);

  // Pointer parallax for the ring.
  useEffect(() => {
    if (mode !== "3d") return;
    const onMove = (e: PointerEvent) => {
      ringState.px = (e.clientX / window.innerWidth) * 2 - 1;
      ringState.py = (e.clientY / window.innerHeight) * 2 - 1;
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    return () => window.removeEventListener("pointermove", onMove);
  }, [mode]);

  // /#launch (the app header's "New scan"): jump to the launcher and focus it.
  useEffect(() => {
    if (mode === "pending") return;
    const go = () => {
      if (window.location.hash !== "#launch") return;
      const input = document.getElementById("repo-url") as HTMLInputElement | null;
      if (lenisRef.current) lenisRef.current.scrollTo(0, { immediate: true, force: true });
      else window.scrollTo({ top: 0 });
      input?.focus({ preventScroll: true });
    };
    const id = window.setTimeout(go, 0);
    window.addEventListener("hashchange", go);
    return () => {
      window.clearTimeout(id);
      window.removeEventListener("hashchange", go);
    };
  }, [mode]);

  const loaderReady = mode === "reduced" || mode === "nowebgl" || sceneReady;
  const staticVisual = mode === "reduced" || mode === "nowebgl";

  return (
    <div ref={root} className="lp-root" data-mode={mode}>
      <Loader ready={loaderReady} onDone={onLoaderDone} />

      <div className="lp-stage" aria-hidden>
        {mode === "3d" ? <RingCanvas onReady={onSceneReady} /> : null}
      </div>

      <header ref={navRef} className="lp-nav">
        <a href="#launch" className="lp-nav__brand" aria-label="QuantumPatch home">
          <LogoMark size={26} />
          <span className="lp-nav__word">
            Quantum<span>Patch</span>
          </span>
        </a>
        <nav aria-label="Sections" className="lp-nav__links">
          <a href="#harvest">The threat</a>
          <a href="#deadline">Deadline</a>
          <a href="#scan">How it works</a>
          <a href="#fix">Fixes</a>
          <Link href="/app">Workspace</Link>
          <Link href="/demo">Try demo</Link>
        </nav>
        <a href="#launch" className="lp-nav__cta">
          Scan a repo
          <ArrowUpRight size={16} strokeWidth={1.75} aria-hidden />
        </a>
      </header>

      <main>
        {/* 0 · Hero: the problem, stated plainly */}
        <section id="launch" data-chapter="0" className="lp-hero" aria-labelledby="hero-title">
          <div className="lp-hero__copy">
            <p className="lp-badge" data-reveal>
              <span className="lp-badge__dot" aria-hidden />
              Dependabot for post-quantum cryptography
            </p>
            <h1 id="hero-title" className="lp-display">
              <span className="lp-hero__line">
                <span>Quantum computers will break</span>
              </span>
              <span className="lp-hero__line">
                <span>the crypto in your code.</span>
              </span>
            </h1>
            <p className="lp-lede" data-reveal>
              Most repos still lean on <code className="lp-tok">RSA</code> <code className="lp-tok">ECC</code>{" "}
              <code className="lp-tok">MD5</code> and <code className="lp-tok">TLS&nbsp;1.2</code>. QuantumPatch finds
              every one, proves which are real and ships the verified fix as a pull request.
            </p>
            <div data-reveal className="lp-hero__swap">
              <HeroSwap />
            </div>
            <div data-reveal>
              <Launcher inputId="repo-url" />
            </div>
          </div>
          {staticVisual ? <StaticCards className="lp-hero__static" /> : null}
          <div className="lp-hero__foot" data-reveal>
            <Countdown />
            <a href="#harvest" className="lp-scrollcue">
              Scroll to explore
              <ArrowDown size={14} strokeWidth={1.75} aria-hidden />
            </a>
          </div>
        </section>

        {/* 1 · Harvest now, decrypt later */}
        <section id="harvest" data-chapter="1" className="lp-chapter" aria-labelledby="harvest-title">
          <div className="lp-sticky">
            <div className="lp-panel">
              <h2 id="harvest-title" className="lp-h2">
                Harvest now, decrypt later.
              </h2>
              <p>
                Encrypted traffic captured today could reveal its secrets years from now.
              </p>
            </div>
          </div>
        </section>

        {/* 2 · Deadline (typographic) */}
        <section ref={deadline} id="deadline" data-chapter="2" className="lp-chapter lp-chapter--wide" aria-labelledby="deadline-title">
          <div className="lp-sticky">
            <div className="lp-deadline">
              <h2 id="deadline-title" className="lp-h2 lp-deadline__title">
                Three dates every security team now plans around.
              </h2>
              <div className="lp-years" data-tone={currentYear.tone}
                onPointerMove={(event) => {
                  if (event.pointerType === "touch") return;
                  const card = event.currentTarget;
                  const bounds = card.getBoundingClientRect();
                  card.style.setProperty("--glow-x", `${event.clientX - bounds.left}px`);
                  card.style.setProperty("--glow-y", `${event.clientY - bounds.top}px`);
                }}>
                <div className="lp-years__cosmos" aria-hidden="true">
                  {(mode === "3d" || mode === "reduced") && <TimelineCosmos tone={currentYear.tone} reduced={mode === "reduced"} />}
                </div>
                <div className="lp-years__choices" role="group" aria-label="Select a milestone">
                  {YEARS.map((item, index) => (
                    <button key={item.year} type="button" aria-pressed={index === milestone}
                      onClick={() => selectMilestone(index)}>{item.year}</button>
                  ))}
                </div>
                <div className="lp-years__card" key={currentYear.year}>
                  <span className="lp-years__year">{currentYear.year}</span>
                  <p className="lp-years__text">{currentYear.text}</p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 3 · The agent scans */}
        <section id="scan" data-chapter="3" className="lp-chapter lp-chapter--right" aria-labelledby="scan-title">
          <div className="lp-sticky">
            <div className="lp-panel">
              <h2 id="scan-title" className="lp-h2">
                It reads the code, not just the pattern.
              </h2>
              <p>
                Regex finds candidates. Judgement decides which ones matter. Every dismissal comes with the evidence the
                agent used, streamed live as it works.
              </p>
              <ol className="lp-steps" data-stepper>
                {STEPS.map((s, i) => (
                  <li key={s.name} data-step>
                    <span className="lp-steps__n" aria-hidden>
                      {i + 1}
                    </span>
                    <span className="lp-steps__name">{s.name}</span>
                    <span className="lp-steps__text">{s.text}</span>
                  </li>
                ))}
              </ol>
            </div>
          </div>
        </section>

        {/* 4 · Verified fixes */}
        <section id="fix" data-chapter="4" className="lp-chapter" aria-labelledby="fix-title">
          <div className="lp-sticky">
            <div className="lp-panel">
              <h2 id="fix-title" className="lp-h2">
                Only fixes it can prove ship on their own.
              </h2>
              <p>
                Hash, cipher and TLS upgrades are patched, compiled and re-scanned until clean. If a patch fails, the
                error goes back to the model and it tries again. Signature and key-exchange changes move to NIST&apos;s
                lattice standards as diffs for a human to review.
              </p>
              <table className="lp-table">
                <caption className="sr-only">What QuantumPatch migrates, and how</caption>
                <tbody>
                  {MIGRATIONS.map((m) => (
                    <tr key={m.from} data-tier={m.tier}>
                      <th scope="row">{m.from}</th>
                      <td className="lp-table__to">{m.to}</td>
                      <td className="lp-table__how">{m.tier === 1 ? "Auto-fixed, verified" : "Needs review"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="lp-small">Every scan also exports a CycloneDX 1.6 cryptography bill of materials.</p>
            </div>
          </div>
        </section>

        {/* 5 · CTA */}
        <section id="cta" data-chapter="5" className="lp-cta" aria-labelledby="cta-title">
          {staticVisual ? <StaticCards fixed className="lp-cta__static" /> : null}
          <div className="lp-cta__inner">
            <h2 id="cta-title" className="lp-cta__title">
              Find out where you stand.
            </h2>
            <p className="lp-cta__sub">One repo URL. About a minute. A pull request at the end.</p>
            <Launcher inputId="repo-url-cta" submitLabel="Scan" compact />
          </div>
        </section>
      </main>

      <footer className="lp-footer">
        <span className="lp-footer__brand">
          <LogoMark size={16} /> QuantumPatch · Iterate &apos;26
        </span>
        <span>NIST IR 8547 · CNSA 2.0 · FIPS 203 · FIPS 204 · CycloneDX 1.6</span>
      </footer>
    </div>
  );
}
