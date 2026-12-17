// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
import { CanvasTexture, LinearFilter, SRGBColorSpace } from "three";

/**
 * The 12 cards in the ring: one real-looking crypto finding each.
 * kind decides what happens to it as the story plays:
 *   tier1 → flips to a verified (seaglass) fix
 *   tier2 → flips to a reviewed PQC migration (lattice)
 *   fp    → the AI dismisses it during the scan
 */
export type CardKind = "tier1" | "tier2" | "fp";

export type CardSpec = {
  algo: string;
  file: string;
  line: number;
  kind: CardKind;
  note: string;
  target: string;
  result: string;
};

export const CARDS: CardSpec[] = [
  { algo: "RSA-2048", file: "auth/jwt.py", line: 42, kind: "tier2", note: "Signs 30-day session tokens", target: "ML-DSA-65", result: "FIPS 204 · needs review" },
  { algo: "MD5", file: "accounts/reset.py", line: 118, kind: "tier1", note: "Password-reset token", target: "SHA-256", result: "Syntax ✓  Re-scan ✓" },
  { algo: "MD5", file: "static/cache.py", line: 8, kind: "fp", note: "ETag for public assets", target: "Dismissed", result: "Not a security use" },
  { algo: "ECDH P-256", file: "export/archive.go", line: 27, kind: "tier2", note: "Keys long-term archives", target: "ML-KEM-768", result: "FIPS 203 · needs review" },
  { algo: "3DES", file: "session/cookie.py", line: 41, kind: "tier1", note: "Encrypts session cookie", target: "AES-256-GCM", result: "Syntax ✓  Re-scan ✓" },
  { algo: "SHA-1", file: "CONTRIBUTING.md", line: 54, kind: "fp", note: "Public commit hash", target: "Dismissed", result: "No confidentiality risk" },
  { algo: "TLS 1.2", file: "config/settings.py", line: 152, kind: "tier1", note: "Outbound TLS floor", target: "TLS 1.3", result: "Syntax ✓  Re-scan ✓" },
  { algo: "ECDSA", file: "billing/sign.js", line: 63, kind: "tier2", note: "Signs invoices", target: "ML-DSA-65", result: "FIPS 204 · needs review" },
  { algo: "rsa", file: "requirements.txt", line: 19, kind: "fp", note: "Unused transitive pin", target: "Dismissed", result: "No call sites" },
  { algo: "SHA-1", file: "lab/hmac.py", line: 12, kind: "tier1", note: "HMAC for CSRF nonce", target: "HMAC-SHA-256", result: "Syntax ✓  Re-scan ✓" },
  { algo: "DH-1024", file: "nginx/tls.conf", line: 9, kind: "tier2", note: "Key exchange group", target: "X25519MLKEM768", result: "Hybrid · needs review" },
  { algo: "MD5", file: "tests/test_hash.py", line: 33, kind: "fp", note: "Test fixture", target: "Dismissed", result: "Not shipped" },
];

export const CARD_W = 2.2;
export const CARD_H = 1.375; // 16:10
const PX_W = 704;
const PX_H = 440;

function cssVar(name: string, fallback: string) {
  if (typeof window === "undefined") return fallback;
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

/**
 * Draws one card face in WHITE on a translucent dark glass panel.
 * The material colour multiplies it, so one texture serves every tint.
 */
function drawFace(spec: CardSpec, side: "front" | "back") {
  const canvas = document.createElement("canvas");
  canvas.width = PX_W;
  canvas.height = PX_H;
  const ctx = canvas.getContext("2d")!;
  const text = cssVar("--font-text", "system-ui");
  const mono = cssVar("--font-plex-mono", "ui-monospace");
  const dots = cssVar("--font-dots", text);

  // Glass body
  const g = ctx.createLinearGradient(0, 0, PX_W, PX_H);
  g.addColorStop(0, "rgba(52, 60, 86, 0.82)");
  g.addColorStop(1, "rgba(16, 20, 33, 0.9)");
  roundRect(ctx, 3, 3, PX_W - 6, PX_H - 6, 30);
  ctx.fillStyle = g;
  ctx.fill();

  // Sheen
  const sheen = ctx.createLinearGradient(0, 0, 0, PX_H * 0.5);
  sheen.addColorStop(0, "rgba(255,255,255,0.10)");
  sheen.addColorStop(1, "rgba(255,255,255,0)");
  ctx.fillStyle = sheen;
  ctx.fill();

  // Border (bright: bloom picks it up)
  ctx.lineWidth = 4;
  ctx.strokeStyle = "rgba(255,255,255,1)";
  ctx.stroke();

  const pad = 44;
  ctx.fillStyle = "rgba(255,255,255,0.78)";
  ctx.font = `500 26px ${mono}`;
  ctx.textBaseline = "top";

  if (side === "front") {
    ctx.fillText(`${spec.file}:${spec.line}`, pad, pad);
    // status dot
    ctx.beginPath();
    ctx.arc(PX_W - pad - 8, pad + 13, 9, 0, Math.PI * 2);
    ctx.fillStyle = "rgba(255,255,255,0.95)";
    ctx.fill();

    ctx.fillStyle = "#ffffff";
    ctx.font = `800 104px ${dots}`;
    ctx.fillText(spec.algo, pad - 4, 120);

    ctx.fillStyle = "rgba(255,255,255,0.7)";
    ctx.font = `500 30px ${text}`;
    ctx.fillText(spec.note, pad, PX_H - pad - 34);
  } else {
    ctx.fillText(spec.kind === "fp" ? "AI verdict" : `${spec.algo}  →`, pad, pad);
    ctx.fillStyle = "#ffffff";
    const big = spec.target.length > 11 ? 70 : 96;
    ctx.font = `800 ${big}px ${dots}`;
    ctx.fillText(spec.target, pad - 4, 138);
    // check / review glyph
    ctx.lineWidth = 6;
    ctx.strokeStyle = "#ffffff";
    ctx.beginPath();
    if (spec.kind === "tier1") {
      ctx.moveTo(PX_W - pad - 34, pad + 14);
      ctx.lineTo(PX_W - pad - 20, pad + 28);
      ctx.lineTo(PX_W - pad + 4, pad + 2);
    } else {
      ctx.arc(PX_W - pad - 12, pad + 14, 13, 0, Math.PI * 2);
    }
    ctx.stroke();
    ctx.fillStyle = "rgba(255,255,255,0.75)";
    ctx.font = `500 30px ${text}`;
    ctx.fillText(spec.result, pad, PX_H - pad - 34);
  }

  const tex = new CanvasTexture(canvas);
  tex.colorSpace = SRGBColorSpace;
  tex.minFilter = LinearFilter;
  tex.anisotropy = 4;
  return tex;
}

export function buildCardTextures() {
  return CARDS.map((c) => ({ front: drawFace(c, "front"), back: drawFace(c, "back") }));
}
